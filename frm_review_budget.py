#!/usr/bin/env python3
"""Parameterized Human-Attention Layered Review Guard (Pure Python 3.10+
Stdlib).

Clean-Sheet LangSec verifier enforcing explicit caller-supplied attention
budgets
(`max_facts`, `max_categories`, `max_universals`, `max_front_words`) while
eliminating
CommonMark/HTML5 parser-differential bypasses via fail-closed lexical intake
and a
deterministic linear-time O(n) Strict Clean-Markdown subset.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import html
import json
import math
import os
import re
import stat
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NamedTuple, NoReturn, Sequence
from urllib.parse import unquote, urlsplit

REPORT_SCHEMA, INPUT_JSON_SCHEMA = (
    "frm_review_budget_report/v1", "frm_review_budget/v1"
)
EXIT_PASS, EXIT_FAIL_CLOSED = 0, 2
MAX_CLI_INT_DIGITS, MAX_JSON_NESTING_DEPTH, MAX_FOOTER_LINK_LABEL_WORDS = (
    18, 64, 12
)
MAX_BUDGET_INT_VALUE = 10**MAX_CLI_INT_DIGITS - 1

_STRICT_ASCII_INT_RE = re.compile(r"^(?:0|-?[1-9][0-9]*)$", re.A)
_FORBIDDEN_CPS = frozenset({0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180B,
    0x180C, 0x180D, 0x180E, 0x180F, 0x1BC9D, 0x2800, 0x3164, 0xFFA0, 0xFFFC})
# CommonMark §2.4 minus ',' (LaTeX `\,`)
_FORBIDDEN_BS_PUNCT = frozenset("!\"#$%&'()*+-./:;<=>?@[\\]^_`{|}~")
_ASCII_CTRL_SURR_RE = re.compile(r"[\x00-\x1f\x7f\ud800-\udfff]")
_DEST_ATOM = r"(?:[^\s<>\"'`\x00\x01()\\]|\([^\s<>\"'`\x00\x01()\\]*\))+"
_LINKED_IMG_RE = re.compile(rf"(?<!\!)\[\!\[([^\[\]\x01]*)\]\(({
    _DEST_ATOM})\)\]\(({_DEST_ATOM})\)")
_LEAF_LINK_RE = re.compile(rf"(!?)\[([^\[\]\x01]*)\]\(({_DEST_ATOM})\)")
_SENTINEL_RE = re.compile(r"\x00C(\d+)\x00|\x01([LI])(\d+)\x01")
_HTML_ENTITY_RE = re.compile(r"&(?:#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|"
    r"[A-Za-z][A-Za-z0-9]{1,31});",
    re.A)
_INLINE_HAZARD_RE = re.compile(r"<!--|-->|<([A-Za-z][A-Za-z0-9+.-]{1,31}:"
    r"[\x21-\x3b\x3d\x3f-\x7e]*)>|<([A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[^<>\s]+)"
    r">|<[A-Za-z/!?]|&(?:#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|"
    r"[A-Za-z][A-Za-z0-9]{1,31});|\\.",
    re.A)
_FENCE_TOP_RE, _INDENTED_FENCE_RE, _CORPUS_FENCE_RE, _FENCE_MARK_RE = (
    re.compile(r"^(`{3,}|~{3,})(.*)$"),
    re.compile(r"^ {1,3}(`{3,}|~{3,})(.*)$"),
    re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$"), re.compile(r"`{3,}|~{3,}")
)
_CONTAINER_STEP_RE = re.compile(r" {0,3}(?:> ?|(?:[-*+]|[0-9]{1,9}[.)])(?: {1,"
    r"4}|$))",
    re.A)
_LIST_ITEM_RE = re.compile(
    r"^( *)(?:([-*+])|([0-9]{1,9})([.)]))(?:( +)(.*)|$)",
    re.A,
)
_ATX_HEADING_RE = re.compile(r" {0,3}(#{1,6})(?: +(.*)| *)$")
_SETEXT_EQ_RE, _SETEXT_DASH_RE = re.compile(r"=+ *$"), re.compile(r"-+ *$")
_THEMATIC_BREAK_RE = re.compile(r"^ {0,3}(?:(\* *){3,}|(- *){3,}|(_ *){3,})$")
_REF_DEF_START_RE, _REF_DEF_CLOSE_RE = (
    re.compile(r"\[(?:\\.|[^\[\]\\])+\]:"),
    re.compile(r"(?:\\.|[^\[\]\\])*\]:")
)
_EXEC_SUMMARY_RE = re.compile(r"^(?:[0-9]+(?:\.[0-9]+)*\.? +)?(?:overall +)"
    r"?executive +summary\b",
    re.I | re.A)
_LAYER_HEADING_RE = re.compile(r"^(?:[0-9]+(?:\.[0-9]+)*\.? +)?layer\b",
    re.I | re.A)
_TRAILING_COUNT_RE = re.compile(r"\(([0-9]+)\) *:?$", re.A)
_BUCKET_PATTERNS = (
    ("categories",
    re.compile(
        r"^(?:(?:key|summary|core) +)?categor(?:y|ies)(?: *\([0-9]+\))? *:?$",
        re.I | re.A)),
    ("facts",
    re.compile(
        r"^(?:(?:verified|key|core|empirical) +)?facts?(?: *\([0-9]+\))? *:?$",
        re.I | re.A)),
    ("candidate_universals",
    re.compile(
        r"^(?:candidate +)?universals?(?: +for +testing)?(?: *\([0-9]+\))? *:"
        r"?$",
        re.I | re.A)),
)
_LABELED_SUBBULLET_RE = re.compile(r"^(?:\*\*[^*]{2,60}:\*\*|"
    r"[A-Za-z][A-Za-z0-9 _/-]{1,40}:) +\S",
    re.A)
_LINK_FOOTER_LABEL_RE = re.compile(r"^(?:\*\*|__)(?:deeper +(?:sipping|"
    r"reading)|sources?|source +pack|backing +(?:sources?|links?|corpus)|"
    r"primary +(?:sources?|reads?)|references?|evidence|further +reading):?(?:"
    r"\*\*|__):? *",
    re.I | re.A)
_WWCS_HEADING_RE = re.compile(r"^(?:[0-9]+(?:\.[0-9]+)*\.? +)?what +we "
    r"+cannot +say *:?$",
    re.I | re.A)
_WWCS_INLINE_RE = re.compile(r"^( *)(?:[-*+] +|[0-9]{1,9}[.)] +)(?:\*\*what "
    r"+we +cannot +say:\*\*|\*\*what +we +cannot +say\*\*:|__what +we +cannot "
    r"+say:__|__what +we +cannot +say__:|what +we +cannot +say:) *(.*)$",
    re.I | re.A)
_EPISTEMIC_PREFIX_LOOP_RE = re.compile(r"(?:what +we +(?:can|cannot) +(?:say|"
    r"falsify)(?: *: *| +|$))",
    re.I | re.A)
_OTHER_EPISTEMIC_LINE_RE = re.compile(r"^what +we +(?:can +say|(?:can|cannot) "
    r"+falsify)\b",
    re.I | re.A)
_EPISTEMIC_BULLET_RE = re.compile(r"^ {0,3}(?:[-*+] +|[0-9]{1,9}[.)] +)(?:"
    r"\*\*|__)?what +we +(?:can|cannot) +(?:say|falsify)",
    re.I | re.A)
_CERTIFIES_FALSE_RE = re.compile((
    r"(?<![A-Za-z0-9_])["
    r'"'
    r"'`]?certifies_zero_unknowns["
    r'"'
    r"'`]?\s*[:=]\s*["
    r'"'
    r"'`]?false["
    r'"'
    r"'`]?(?![A-Za-z0-9_])"
),
    re.I | re.A)
_CERTIFIES_FALSE_ONLY_RE = re.compile((
    r"^ {0,3}(?:(?:[-*+]|[0-9]{1,9}[.)]) +)?(?:\*\*|__)?["
    r'"'
    r"'`]?certifies_zero_unknowns["
    r'"'
    r"'`]?\s*[:=]\s*["
    r'"'
    r"'`]?false["
    r'"'
    r"'`]?(?:\*\*|__)?\.? *$"
),
    re.I | re.A)
_CERTIFIES_TRUE_RE = re.compile((
    r"(?<![A-Za-z0-9_])["
    r'"'
    r"'`]?certifies_zero_unknowns["
    r'"'
    r"'`]?\s*[:=]\s*["
    r'"'
    r"'`]?true["
    r'"'
    r"'`]?(?![A-Za-z0-9_])"
),
    re.I | re.A)
_EDGE_UNDERSCORE_RE = re.compile(r"(?<![A-Za-z0-9_])_+|(?<!_)"
    r"_+(?![A-Za-z0-9_])")
_CAVEAT_STUB_PHRASES = frozenset("|none|n/a|na|nil|null|tbd|todo|nothing|"
    "empty|placeholder|coming soon|work in progress|to be determined|to be "
    "decided|to be written|to be added|to be filled|fill in later|not yet "
    "written|not applicable|none known|none at this time|no caveats|no "
    "limitations|no known caveats|no known limitations|no unknowns|zero "
    "unknowns|nothing we cannot say|what we cannot say|see above|see below|"
    "same as above|lorem ipsum".split(
    "|"))
_CAVEAT_DENIAL_RE = re.compile(r"^no (?:known )?(?:caveats?|limitations?|"
    r"unknowns?)(?: (?:or|and) (?:caveats?|limitations?|unknowns?))*(?: (?:"
    r"exist|apply|here|remain|at this time))?$",
    re.I)
_CAVEAT_PH_STRIP_RE = re.compile(r"\b(?:what\s+we\s+(?:can|cannot)\s+(?:say|"
    r"falsify)|to\s+be\s+(?:determined|decided|written|added|filled|completed)"
    r"|coming\s+soon|work\s+in\s+progress|not\s+(?:yet\s+written|applicable)|"
    r"fill\s+in\s+later|insert\s+(?:caveats?|limitations?|text)\s+here|"
    r"placeholder(?:\s+text)?|none\s+(?:known|at\s+this\s+time)|"
    r"lorem\s+ipsum(?:\s+dolor\s+sit\s+amet)?)\b",
    re.I)
_CAVEAT_STUB_WORDS = frozenset("none na nil null tbd todo nothing empty "
    "placeholder wip later soon etc nbsp zwnj zwj shy".split())
_CAVEAT_DENIAL_INLINE_RE = re.compile(
    r"\b(?:"
    r"(?:there\s+are\s+)?no\s+(?:(?:known|real|remaining|material|open|"
    r"significant|actual|observed)\s+)*"
    r"(?:caveats?|limitations?|unknowns?|issues?|problems?|flaws?|defects?|"
    r"bugs?|errors?|gaps?|risks?|confounds?|biases?)"
    r"(?:\s+(?:or|and)\s+(?:caveats?|limitations?|unknowns?|issues?|problems?|"
    r"flaws?|defects?|bugs?|errors?|gaps?|risks?|confounds?|biases?))*"
    r"(?:\s+(?:exist|apply|here|remain|at\s+this\s+time))?"
    r"|zero\s+(?:(?:known|remaining|open)\s+)*(?:caveats?|limitations?|"
    r"unknowns?|defects?|errors?|issues?|flaws?|bugs?|gaps?|risks?|confounds?|"
    r"biases?)"
    r"(?:\s+(?:or|and)\s+(?:caveats?|limitations?|unknowns?|defects?|errors?|"
    r"issues?|flaws?|bugs?|gaps?|risks?|confounds?|biases?))*"
    r"(?:\s+(?:exist|apply|here|remain|at\s+this\s+time))?"
    r"|free\s+(?:of|from)\s+(?:any\s+)?(?:bias(?:es)?|risks?|errors?|"
    r"unknowns?|flaws?|defects?|caveats?|limitations?|confounds?)"
    r"(?:\s+(?:or|and)\s+(?:bias(?:es)?|risks?|errors?|unknowns?|flaws?|"
    r"defects?|caveats?|limitations?|confounds?))*"
    r"|nothing\s+(?:is\s+)?(?:missing|unknown|untested|unverified|omitted|"
    r"left\s+out|we\s+cannot\s+say)"
    r")\b",
    re.I,
)
_CAVEAT_CJK_DENIAL_INLINE_RE = re.compile(
    r"(?:(?:問題|制約|制限|限界|欠陥|未知|不明点|リスク|課題)(?:は|が|も)?(?:一切|何も|特に)?(?:ありません|ない|"
    r"存在しません|なし)|(?:没有|无)(?:任何)?(?:问题|局限|限制|未知|缺陷|风险|隐患))"
)
_CAVEAT_EPISTEMIC_RE = re.compile(
    r"\b(?:"
    r"cannot(?:\s+rule\s+out)?|can't|"
    r"does\s+not|doesn't|do\s+not|don't|did\s+not|didn't|"
    r"will\s+not|won't|would\s+not|could\s+not|may\s+not|might\s+not|"
    r"must\s+not|"
    r"(?:have|has|were|was)\s+not\s+(?:been\s+)?(?:tested|verified|measured|"
    r"proven|proved|certified|examined|covered|run|ran|executed|validated|"
    r"confirmed|audited|checked|observed|sampled|evaluated|generalized|"
    r"implemented|released|benchmarked|profiled|captured|recorded|tracked|"
    r"logged|monitored|mitigated|patched|addressed|touched|read|inspected|"
    r"accessed)|"
    r"not\s+(?:tested|verified|measured|proven|proved|certified|examined|"
    r"covered|run|ran|executed|prove|verify|establish|claim|certify|"
    r"legal\s+(?:counsel|advice)|whether|benchmarked|profiled|validated|"
    r"confirmed|audited|checked|observed|sampled|evaluated|generalized|"
    r"applicable|established|guaranteed|implemented|released|public|available|"
    r"in\s+scope|sufficient|exhaustive|complete|replace)|"
    r"no\s+(?:gpu|live|empirical|local|external|real|human|hardware|kernel|"
    r"compiled|benchmarks?|models?|training|inference|blind|holdout|vault|"
    r"sealed|public|code|tests?|runs?|measurements?|executions?|evaluations?|"
    r"claims?|guarantees?|proofs?|evidence|transfer|downstream|corpus|bulk|"
    r"full\s+bulk|neural)|"
    r"zero\s+(?:gpu|runs?|samples?|benchmarks?|external|local|compiled|"
    r"hardware|kernel|live|empirical|blind|holdout|models?|inference|training|"
    r"outreach|access|net|public|code|tests?|measurements?|claims?|"
    r"guarantees?)|"
    r"neither\b[^.\n]{1,120}\bnor\b|"
    r"without\s+(?:gpu|live|empirical|testing|verifying|measuring|running|"
    r"proving|compiling|ruling\s+out|hardware|benchmarks?|proof|verification|"
    r"confirmation|validation|calibration|human|downstream|execution|external|"
    r"real|blind|holdout|access|touching)|"
    r"outside\s+(?:this|the|our|public|discrete|current)\s+(?:static\s+|"
    r"software\s+)?(?:audit|scope|review|study|analysis|report|benchmark|"
    r"manuals?|corpus|sample|evaluation)|"
    r"limitations?|limited\s+to|out[- ]of[- ]scope|within[- ]scope|"
    r"scoped\s+to|"
    r"only\s+(?:tested|verified|measured|covered|evaluated|checked|ran|"
    r"applies|valid|proves|demonstrates|covers|cpu|local|synthetic|static|"
    r"partial|these|the\s+`?\d)|"
    r"lack(?:s|ed|ing)?|absent|absence|omitt?(?:ed|ing|s)?|exclud(?:e|es|ed|"
    r"ing)|"
    r"miss(?:es|ed|ing)?|incomplet\w*|insufficient\w*|unable|refus\w*|"
    r"forbid\w*|block\w*|"
    r"un(?:tested|verified|measured|run|checked|audited|validated|confirmed|"
    r"proven|observed|"
    r"known\w*|grounded|resolved|explored|evaluated|replicated|sampled|"
    r"bounded|covered|"
    r"sealed|calibrated|trained|executed|implemented|released|published|"
    r"available|supported|"
    r"reliable|certain\w*|examined|certified|disclosed|model(?:ed|led)|probed|"
    r"documented|"
    r"reported|specified|benchmarked|profiled|instrumented|captured|recorded|"
    r"tracked|logged|"
    r"monitored|mitigated|patched|addressed)|"
    r"blind(?:ed|ness)?|confound(?:s|ed|ing|er|ers)?|"
    r"fail(?:s|ed|ing|ure|ures)?|unknowns?|uncertain(?:ty|ties)?|"
    r"gaps?|caveats?|"
    r"assum(?:e|es|ed|ing|ption|ptions)|prox(?:y|ies)|estimat(?:e|es|ed|ing|"
    r"ion|ions)|"
    r"approximat\w*|hypothes\w*|speculat\w*|provisional|tentative|partial(?:"
    r"ly)?|"
    r"narrow(?:ly)?|synthetic|mock(?:ed|s)?|simulat\w*|extrapolat\w*|"
    r"generaliz\w*|"
    r"bias(?:ed|es)?|leak(?:s|age|ed|ing)?|drift|risks?|hazards?|vulnerab\w*|"
    r"falsif\w*|disprov\w*|refut\w*|invalid\w*|defer(?:red|s|ring)?|pending|"
    r"still\s+(?:need|require|await)\w*|need(?:s)?\s+(?:entry|file|build|"
    r"runtime)[- ]level\s+checks?|heuristics?|rather\s+than|"
    r"open\s+(?:questions?|issues?|gaps?|problems?|unknowns?|risks?|gates?)|"
    r"non[- ]blind|cpu[- ]only|single[- ]core|small[- ]sample|sub[- ]?sample"
    r")\b",
    re.I,
)
_CAVEAT_CJK_EPISTEMIC_RE = re.compile(
    r"(?:制約|制限|限界|のみ|だけ|保証しません|証明しません|検証しません|確認できません|未検証|未確認|未測定|不完全|仮定|推定|未知|"
    r"不能|无法|局限|假设|估计|仅|并未|不保证|不证明)"
)
_HTML_STUFF_RE = re.compile(r"<(?:/ *| *)(?:br|li|ul|ol|p|div|tr|hr)\b",
    re.I | re.A)
_BULLET_GLYPH_RE, _MIDDOT_RE = re.compile(r"[•▪◦▸‣⁃]"), re.compile(r" ·(?= )")
_CJK_OR_NOSPACE_RE = re.compile(r"[\u3040-\u30ff\u3400-\u9fff\uf900-\ufaff\uac"
    r"00-\ud7af\u0e00-\u0e7f]")
_NUM_TOK_RE, _NUM_AFTER_PUNCT_RE = re.compile(r"(?:^|[ (])[0-9]{1,2}[.)] +\S",
    re.A), re.compile(r"[.!?;:] +[0-9]{1,2}[.)] +[A-Za-z]", re.A)
_ENUM_A_RE, _ENUM_B_RE, _PIPE_STUFF_RE = re.compile(r"\(a\) +\S",
    re.I | re.A), re.compile(r"\(b\) +\S",
    re.I | re.A), re.compile(r" \|(?= )")
_ML_LIST_RE, _ML_BQ_RE, _MULTI_PARA_RE = re.compile(r"\n *(?:[-*+]|[0-9]{1,"
    r"9}[.)]) +\S",
    re.A), re.compile(r"(?:^|\n) *>", re.A), re.compile(r"\n *\n", re.A)
_JSON_ROOT_KEYS = frozenset("schema title executive_summary layers "
    "backing_links what_we_cannot_say certifies_zero_unknowns "
    "what_we_can_falsify what_we_cannot_falsify".split())
_JSON_BLOCK_KEYS = frozenset("title categories facts verified_facts "
    "candidate_universals universals backing_links".split())
_JSON_UNIV_KEYS = frozenset("claim kill_condition binary_kill_condition "
    "falsifier scope backing_links".split())
_HYPE_PATTERNS = tuple((k, re.compile(p, re.I)) for k, p in (
    ("revolutionary", r"\brevolutionary\b"),
    ("breakthrough", r"\bbreakthroughs?\b"),
    ("groundbreaking", r"\bgroundbreaking\b"),
    ("game-changing", r"\bgame[- ]chang(?:ing|er)\b"),
    ("world-class", r"\bworld[- ]class\b"),
    ("cutting-edge", r"\bcutting[- ]edge\b"),
    ("next-gen", r"\bnext[- ]gen(?:eration)?\b"),
    ("state-of-the-art", r"\b(?:state[- ]of[- ]the[- ]art|sota)\b"),
    ("unparalleled", r"\bunparalleled\b"),
    ("blazing-fast", r"\bblazing(?:ly)?[- ]fast\b"),
    ("lightning-fast", r"\blightning[- ]fast\b"),
    ("hyper-fast", r"\bhyper[- ]fast\b"),
    ("supercharged", r"\bsupercharged\b"),
    ("turbocharged", r"\bturbocharged\b"),
    ("paradigm-shifting", r"\bparadigm[- ]shifting\b"),
    ("mind-blowing", r"\bmind[- ]blowing\b"),
    ("jaw-dropping", r"\bjaw[- ]dropping\b"),
    ("magical",
    r"\b(?:magical(?:ly)?|works?\s+like\s+magic|magic(?!\s*[-_ ]?(?:bits?|"
    r"numbers?|bytes?|constants?|headers?|cookies?|methods?|values?|words?|"
    r"squares?)))\b"),
    ("effortless", r"\beffortless(?:ly)?\b"),
    ("seamlessly", r"\bseamlessly\b"), ("rock-solid", r"\brock[- ]solid\b"),
    ("battle-tested", r"\bbattle[- ]tested\b"),
    ("best-in-class", r"\bbest[- ]in[- ]class\b"),
    ("industry-leading", r"\bindustry[- ]leading\b"),
    ("bulletproof", r"\bbulletproof\b"),
    ("flawless", r"\bflawless(?:ly)?\b"), ("superhuman", r"\bsuperhuman\b"),
    ("100-percent-guaranteed", r"\b100%\s+guaranteed(?!\s+termination\b)\b"),
    ("unlock-the-power", r"\bunlock\s+the\s+(?:full\s+)?power\b"),
    ("multiplier-hype",
    r"\b(?:10|50|100|1000)x\s+(?:faster|better|smarter)\b"),
))
_BIB_HEADING_RE = re.compile(
    r"^(?:[0-9]+(?:\.[0-9]+)*\.? +)?(?:numbered +)?(?:live[- ]verified +)?(?:"
    r"verified +)?(?:bibliography|references|works +cited|primary +sources)\b",
    re.I | re.A,
)
_VERIFIED_BIB_MAGICAL_TITLES = (
    "the magical number 4 in short-term memory",
    "the magical number seven, plus or minus two",
)
_CODE_CONFIG_ASSIGN_RE = re.compile(
    r"^(?:sota|magic(?:_[a-z0-9_]+)?)\s*[:=]\s*(?:true|false|null|none|"
    r"[+-]?\d+(?:\.\d+)?)$",
    re.I | re.A,
)
_CODE_FILE_EXT_RE = re.compile(
    r"\.(?:md|py|json|jsonl|ndjson|toml|ya?ml|conf|cfg|ini|txt|csv|tsv|sh|rs|"
    r"c|cc|cpp|h|hpp|cu|js|ts|so|bin|npz|pt|safetensors|svg|png|pdf|html|xml|"
    r"sql|sqlite|db|log)$",
    re.I | re.A,
)
_CODE_NEUTRAL_SLUG_RE = re.compile(r"^(?:sota|magic)(?:[-_][A-Za-z0-9]+)+(?:"
    r"\.[A-Za-z0-9]+)?$",
    re.I | re.A)
_CODE_NEUTRAL_FLAG_RE = re.compile(r"^--(?:sota|magic)(?:-[A-Za-z0-9]+)*$",
    re.I | re.A)
_CODE_NEUTRAL_HYPE_LABELS = frozenset({"state-of-the-art", "magical"})
_CODE_SHEBANG_RE = re.compile(r"^#![^\s!]+")
_CODE_REGEX_LOOK_RE = re.compile(r"\(\?<?!")
_CODE_MACRO_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*!(?=[\(\[\{])")
_CODE_FACTORIAL_RE = re.compile(r"(?:(?<![A-Za-z0-9_])[nkmijrNKM]|\d+|\))"
    r"!(?![A-Za-z0-9_!])")
_CODE_PREFIX_BANG_RE = re.compile(r"(?<![A-Za-z0-9_!])!(?=[A-Za-z0-9_(\[{])")
_HYPE_EMOJIS = ("🚀", "🔥", "💥", "🤯", "✨", "🎉", "⚡", "💯", "🏆", "💎")
_BADGE_URL_RE = re.compile(r"(?:shields\.io|badgen\.net|badge\.fury\.io|"
    r"codecov\.io|coveralls\.io|/badge\.svg\b|/actions/workflows/[^)/\s]+/"
    r"badge)",
    re.I | re.A)
_FULL_SHA256_RE, _ISO_TS_RE = re.compile(r"\b[0-9a-fA-F]{64}\b",
    re.A), re.compile(r"\b[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:"
    r"[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})?\b",
    re.A)
_TELEMETRY_KV_RE = re.compile(r"\b(?:p99|p95|p50|latency_ms|vram_mib|vram_gb|"
    r"gpu_util|rss_mb|tok/s|tokens_per_sec|throughput|grad_norm|train_loss|"
    r"eval_loss|step_ms|cuda_mem|mem_alloc) *[:=] *[-+]?[0-9]",
    re.I | re.A)
_LOG_LINE_RE = re.compile(r"^ *(?:(?:> *|(?:[-*+]|[0-9]{1,9}[.)]) +)*)(?:"
    r"\[[0-9]{4}-[0-9]{2}-[0-9]{2}|(?:INFO|DEBUG|TRACE|WARN|WARNING|ERROR) *[:"
    r"|\]]|[0-9]{4}-[0-9]{2}-[0-9]{2} +[0-9]{2}:[0-9]{2}:[0-9]{2})",
    re.A)
_FRONT_MACHINE_HEADING_RE = re.compile(r"^(?:[0-9]+(?:\.[0-9]+)*\.? +)?(?:"
    r"agent +contract|machine +contract|wire +protocol|raw +telemetry|"
    r"telemetry +dump|api +wire +schema|full +json +schema)\b",
    re.I | re.A)
_GFM_DELIM_RE = re.compile(r"^ *:?-{1,}:? *$", re.A)
_AXIOM0_MARKER_LINES = frozenset({
    "<!-- ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->",
    "<!-- /ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->",
})

class BudgetValidationError(ValueError):
    """Raised on invalid, omitted, bool, float, non-finite, or out-of-range
    caps.
    """

@dataclass(frozen=True)
class _Issue:
    """Represent issue state and behavior."""
    code: str
    location: str
    message: str
    def to_dict(self) -> dict[str, str]:
        """Serialize object to a plain dictionary."""
        return {"code": self.code, "location": self.location,
            "message": self.message}

class Violation(_Issue):
    """Represent violation state and behavior."""
class Advisory(_Issue):
    """Represent advisory state and behavior."""

ExtractedLink = NamedTuple("ExtractedLink",
    [("raw_target", str), ("line_no", int), ("is_image", bool),
    ("counts_as_backing", bool)])
CodeBlockSpan = NamedTuple("CodeBlockSpan",
    [("start_line", int), ("end_line", int), ("kind", str), ("lang", str),
    ("lines", tuple[str, ...]), ("unclosed", bool)])
class InlineToken(NamedTuple):
    """Represent inline token state and behavior."""
    kind: str
    text: str
    target: str
    children: tuple["InlineToken", ...] = ()
ScannedLine = NamedTuple("ScannedLine",
    [("line_no", int), ("raw", str), ("tokens", tuple[InlineToken, ...])])
CleanDocScan = NamedTuple("CleanDocScan",
    [("normalized_text", str), ("lines", list[str]),
    ("non_code_lines", list[ScannedLine]),
    ("code_blocks", list[CodeBlockSpan]), ("links", list[ExtractedLink]),
    ("violations", list[Violation])])

def _validate_strict_int(name: str, value: Any, *, min_value: int) -> int:
    """Validate strict int."""
    if value is None or isinstance(value,
        (bool, float)) or type(value) is not int or not (min_value <= value
        <= MAX_BUDGET_INT_VALUE):
        raise BudgetValidationError(f"Invalid or missing parameter '{
            name}': {
                value!r} (expected int in [{
                    min_value}, {MAX_BUDGET_INT_VALUE}]).")
    return value

def validate_positive_int(name: str, value: Any) -> int:
    """Validate positive int."""
    return _validate_strict_int(name, value, min_value=1)

def validate_non_negative_int(name: str, value: Any) -> int:
    """Validate non negative int."""
    return _validate_strict_int(name, value, min_value=0)

def parse_cli_int_strict(flag_name: str, raw: str | None, *,
    min_value: int = 1) -> int:
    """Parse CLI int strict."""
    if (
        not isinstance(raw, str)
        or not raw
        or raw != raw.strip()
        or not _STRICT_ASCII_INT_RE.match(raw)
        or len(raw.lstrip("-")) > MAX_CLI_INT_DIGITS
    ):
        raise BudgetValidationError(f"Invalid or missing CLI integer '--{
            flag_name}': {raw!r}.")
    return _validate_strict_int(flag_name, int(raw, 10), min_value=min_value)

@dataclass(frozen=True, kw_only=True)
class ReviewBudget:
    """Represent review budget state and behavior."""
    max_facts: int
    max_categories: int
    max_universals: int
    def __post_init__(self) -> None:
        """Validate fields after dataclass initialization."""
        validate_positive_int("max_facts", self.max_facts)
        validate_positive_int("max_categories", self.max_categories)
        validate_positive_int("max_universals", self.max_universals)
    def to_dict(self) -> dict[str, int]:
        """Serialize object to a plain dictionary."""
        return {"max_facts": self.max_facts,
            "max_categories": self.max_categories,
            "max_universals": self.max_universals}

def _validate_review_args(mf: int, mc: int, mu: int, allow_s: bool,
    rej_p: bool, max_s: int | None, verify_a: bool = False) -> ReviewBudget:
    """Validate review args."""
    budget = ReviewBudget(max_facts=mf, max_categories=mc, max_universals=mu)
    if not all(isinstance(b, bool) for b in (allow_s, rej_p, verify_a)):
        raise BudgetValidationError("Boolean flags must be strict bool.")
    if max_s is not None:
        validate_non_negative_int("max_semicolons_per_item", max_s)
    return budget

# --- Safe File, Path & Symlink Containment (Never Raises Uncaught
# OSError/ValueError) ---

def _eloop(exc: BaseException, fallback: str) -> str:
    """Handle eloop."""
    return "SYMLINK_LOOP" if (isinstance(exc, OSError)
        and getattr(exc, "errno", None)
        == errno.ELOOP) or (isinstance(exc, RuntimeError) and "symlink loop"
        in str(exc).lower()) else fallback

def _has_symlink(path: Path, stop_at: Path | None = None) -> bool:
    """Return whether has symlink."""
    cur, seen = path, set()
    while cur not in seen:
        seen.add(cur)
        try:
            if cur.is_symlink():
                return True
        except (OSError, ValueError, UnicodeError):
            return True
        if (stop_at is not None and cur == stop_at) or cur.parent == cur:
            break
        cur = cur.parent
    return False

def _raw_path_parts(path: str | Path) -> tuple[bool, list[str]]:
    """Split a path on '/' without lexically collapsing '..' segments."""
    s = str(path)
    is_abs = s.startswith("/")
    parts = [seg for seg in s.split("/") if seg and seg != "."]
    return is_abs, parts


def _has_symlink_raw(path: str | Path, *, base_dir: Path | None = None,
    skip_prefix: Path | None = None) -> bool:
    """Check whether any raw path component (before '..' collapse) is a
    symlink.
    """
    is_abs, parts = _raw_path_parts(path)
    if skip_prefix is not None:
        sp_abs, sp_parts = _raw_path_parts(skip_prefix)
        if is_abs == sp_abs and parts[:len(sp_parts)] == sp_parts:
            cur = Path(skip_prefix)
            parts = parts[len(sp_parts):]
        else:
            cur = Path("/" if is_abs else (base_dir or "."))
    else:
        cur = Path("/" if is_abs else (base_dir or "."))
    for seg in parts:
        if seg == "..":
            cur = cur / seg
            continue
        cur = cur / seg
        try:
            if stat.S_ISLNK(os.lstat(cur).st_mode):
                return True
        except FileNotFoundError:
            return False
        except (OSError, ValueError, UnicodeError):
            return True
    return False


def _is_symlink_loop_path(path: Path) -> bool:
    """Return whether is symlink loop path."""
    try:
        os.stat(path)
        return False
    except OSError as exc:
        return getattr(exc, "errno", None) == errno.ELOOP


def _open_reg_nofollow(
    path: str | Path,
    *,
    label: str,
    root_res: Path | None = None,
    raw_root: Path | None = None,
    base_dir: Path | None = None,
    raw_rel: str | Path | None = None,
    not_file_code: str = "TARGET_NOT_FILE",
    not_found_code: str = "TARGET_NOT_FOUND",
) -> tuple[int | None, os.stat_result | None, Violation | None]:
    """Open regular file with per-component dir_fd O_DIRECTORY|O_NOFOLLOW
    (never collapsing '..').
    """
    try:
        p = Path(path)
    except (TypeError, ValueError) as exc:
        return None, None, Violation("TARGET_READ_ERROR", label,
            f"Invalid path '{path}': {exc}")
    if "\x00" in str(p) or (raw_rel is not None and "\x00" in str(raw_rel)):
        return None, None, Violation("TARGET_READ_ERROR", label,
            "Path contains embedded NUL byte.")
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    file_flags = os.O_RDONLY | o_nofollow | o_nonblock
    fd: int | None = None
    dfd: int | None = None
    try:
        if base_dir is not None and raw_rel is not None:
            _, walk_parts = _raw_path_parts(raw_rel)
            start_dir: str | Path = base_dir
        else:
            p_abs, p_parts = _raw_path_parts(p)
            start_dir = "/" if p_abs else "."
            walk_parts = p_parts
            if root_res is not None:
                # Strip ONLY an exact caller-supplied root prefix (resolving
                # that prefix once);
                # never call abspath/normpath so '..' across any symlink inside
                # root stays visible.
                prefixes = [root_res]
                if raw_root is not None:
                    prefixes.insert(0, raw_root)
                for pref in prefixes:
                    pr_abs, pr_parts = _raw_path_parts(pref)
                    if p_abs == pr_abs and p_parts[:len(pr_parts)] == pr_parts:
                        start_dir = root_res
                        walk_parts = p_parts[len(pr_parts):]
                        break
        if not walk_parts:
            return None, None, Violation(not_file_code, label,
                f"Not a regular file: {path}")
        dfd = os.open(start_dir, os.O_RDONLY | o_directory)
        for part in walk_parts[:-1]:
            if part == "..":
                ndfd = os.open("..", os.O_RDONLY | o_directory, dir_fd=dfd)
            else:
                ndfd = os.open(part, os.O_RDONLY | o_directory | o_nofollow,
                    dir_fd=dfd)
            os.close(dfd)
            dfd = ndfd
        last = walk_parts[-1]
        if last == "..":
            return None, None, Violation(not_file_code, label,
                f"Not a regular file: {path}")
        fd = os.open(last, file_flags, dir_fd=dfd)
        os.close(dfd)
        dfd = None
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            fd = None
            return None, None, Violation(not_file_code, label,
                f"Not a regular file: {path}")
        return fd, st, None
    except FileNotFoundError:
        return None, None, Violation(not_found_code, label,
            f"Target file does not exist: {path}")
    except IsADirectoryError:
        return None, None, Violation(not_file_code, label,
            f"Not a regular file: {path}")
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            code = (
                "SYMLINK_LOOP" if _is_symlink_loop_path(p)
                else "SYMLINK_REJECTED"
            )
            return None, None, Violation(code, label,
                f"Symlink rejected (O_NOFOLLOW) for '{path}': {exc}")
        if exc.errno == errno.ENOTDIR:
            if _has_symlink_raw(p, skip_prefix=raw_root or root_res):
                code = (
                    "SYMLINK_LOOP" if _is_symlink_loop_path(p)
                    else "SYMLINK_REJECTED"
                )
                return None, None, Violation(code, label,
                    f"Symlink component rejected (O_NOFOLLOW) for '{
                        path}': {exc}")
            return None, None, Violation(not_found_code, label,
                f"Path component is not a directory: {path}")
        return None, None, Violation(_eloop(exc, "TARGET_READ_ERROR"), label,
            f"Failed to open '{path}': {exc}")
    except (TypeError, ValueError, RuntimeError, UnicodeError) as exc:
        return None, None, Violation(_eloop(exc, "TARGET_READ_ERROR"), label,
            f"Failed to open '{path}': {exc}")
    finally:
        if dfd is not None:
            try:
                os.close(dfd)
            except OSError:
                pass


def _read_utf8_from_fd(fd: int, *, label: str,
    path_desc: str) -> tuple[str | None, Violation | None]:
    """Read UTF-8 from file descriptor."""
    try:
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read()
    except (OSError, ValueError, RuntimeError, UnicodeError) as exc:
        return None, Violation(_eloop(exc, "TARGET_READ_ERROR"), label,
            f"Failed to read '{path_desc}': {exc}")
    if b"\x00" in raw:
        return None, Violation("TARGET_BINARY_OR_NULL_BYTE", label,
            f"Binary/NUL byte in '{path_desc}'.")
    try:
        return raw.decode("utf-8"), None
    except UnicodeDecodeError as exc:
        return None, Violation("TARGET_INVALID_UTF8", label,
            f"Invalid UTF-8 in '{path_desc}': {exc}")


def _read_utf8_text_with_stat(
    path: str | Path,
    *,
    label: str,
    root_res: Path | None = None,
    raw_root: Path | None = None,
    base_dir: Path | None = None,
    raw_rel: str | Path | None = None,
) -> tuple[str | None, os.stat_result | None, Violation | None]:
    """Read UTF-8 text with stat."""
    fd, st, err = _open_reg_nofollow(
        path, label=label, root_res=root_res, raw_root=raw_root,
        base_dir=base_dir, raw_rel=raw_rel
    )
    if err is not None or fd is None:
        return None, None, err
    txt, rerr = _read_utf8_from_fd(fd, label=label, path_desc=str(path))
    if rerr is not None:
        return None, None, rerr
    return txt, st, None


def _read_utf8_text(
    path: str | Path,
    *,
    label: str,
    root_res: Path | None = None,
    raw_root: Path | None = None,
    base_dir: Path | None = None,
    raw_rel: str | Path | None = None,
) -> tuple[str | None, Violation | None]:
    """Read UTF-8 text."""
    txt, _, err = _read_utf8_text_with_stat(
        path, label=label, root_res=root_res, raw_root=raw_root,
        base_dir=base_dir, raw_rel=raw_rel
    )
    return txt, err

def _resolve_root(corpus_root: str | Path | None, *,
    default_root: Path | None) -> tuple[Path | None, Violation | None]:
    """Resolve root."""
    if corpus_root is not None and not isinstance(corpus_root, (str, Path)):
        return None, Violation("CORPUS_ROOT_NOT_FOUND", "corpus_root",
            f"Invalid corpus root type: {type(corpus_root).__name__}.")
    raw_root = Path(corpus_root) if corpus_root is not None else default_root
    if raw_root is None or "\x00" in str(raw_root):
        return None, Violation("CORPUS_ROOT_NOT_FOUND", "corpus_root",
            "Corpus root unavailable or invalid.")
    try:
        if not stat.S_ISDIR(os.stat(raw_root).st_mode):
            return None, Violation("CORPUS_ROOT_NOT_DIR", str(raw_root),
                f"Not a directory: {raw_root}")
        return raw_root.resolve(strict=True), None
    except FileNotFoundError:
        return None, Violation("CORPUS_ROOT_NOT_FOUND", str(raw_root),
            f"Directory does not exist: {raw_root}")
    except (OSError, ValueError, RuntimeError, UnicodeError) as exc:
        return None, Violation(_eloop(exc, "CORPUS_ROOT_NOT_FOUND"),
            str(raw_root), str(exc))

def _check_containment(target_path: Path, root_res: Path, *, location: str,
    raw_root: Path | None = None) -> tuple[Path | None, Violation | None]:
    """Check containment and return validation results."""
    has_sym = _has_symlink_raw(target_path,
        skip_prefix=raw_root
        or root_res) or _has_symlink(Path(os.path.abspath(str(target_path))))
    try:
        res_soft = target_path.resolve(strict=False)
        res_soft.relative_to(root_res)
    except ValueError:
        return res_soft, Violation("SYMLINK_TRAVERSAL_ESCAPE" if has_sym
            else "PATH_TRAVERSAL_ESCAPE", location,
            f"Target escapes corpus root '{root_res}'.")
    except (OSError, RuntimeError, UnicodeError) as exc:
        return None, Violation(_eloop(exc, "TARGET_READ_ERROR"), location,
            str(exc))
    try:
        res = target_path.resolve(strict=True)
        res.relative_to(root_res)
        return res, None
    except FileNotFoundError:
        if has_sym:
            return None, Violation("SYMLINK_REJECTED", location,
                f"Dangling symlink rejected for '{target_path}'.")
        return None, Violation("TARGET_NOT_FOUND", location,
            f"Target file does not exist: {target_path}")
    except ValueError:
        return target_path.resolve(strict=True), Violation("SYMLINK_TRAVERSAL_"
            "ESCAPE"
            if has_sym else "PATH_TRAVERSAL_ESCAPE",
            location, f"Target escapes corpus root '{root_res}'.")
    except (OSError, RuntimeError, UnicodeError) as exc:
        return None, Violation(_eloop(exc, "TARGET_READ_ERROR"), location,
            str(exc))

def _open_review_target(path: str | Path,
    corpus_root: str | Path | None) -> tuple[Path | None, str | None,
    Path | None, Path | None, list[Violation], bool]:
    """Open review target."""
    try:
        p, tstr = Path(path), str(path)
    except (TypeError, ValueError) as exc:
        return None, None, None, None, [Violation("TARGET_READ_ERROR",
            "target", str(exc))], True
    if "\x00" in tstr:
        return p, None, None, None, [Violation("TARGET_READ_ERROR", tstr,
            "Path contains embedded NUL byte.")], True
    if corpus_root is not None:
        raw_root = Path(corpus_root) if isinstance(corpus_root,
            (str, Path)) else None
        root_res, root_err = _resolve_root(corpus_root, default_root=None)
        if root_err or root_res is None:
            return p, None, None, None, [root_err] if root_err else [], True
        # Check symlink/path escape FIRST (without reading outside files);
        # allow dangling in-root symlinks
        # to be reported cleanly as SYMLINK_REJECTED via _open_reg_nofollow.
        has_sym = _has_symlink_raw(p, skip_prefix=raw_root or root_res)
        try:
            p.resolve(strict=False).relative_to(root_res)
        except ValueError:
            code = "SYMLINK_TRAVERSAL_ESCAPE" if (has_sym
                or _has_symlink(
                    Path(
                        os.path.abspath(str(p))))) else "PATH_TRAVERSAL_ESCAPE"
            return p, None, root_res, None, [Violation(code, tstr,
                f"Target escapes corpus root '{root_res}'.")], True
        except (OSError, RuntimeError, UnicodeError) as exc:
            return p, None, root_res, None, [Violation(
                _eloop(exc, "TARGET_READ_ERROR"), tstr, str(exc))], True
        text, st, rerr = _read_utf8_text_with_stat(p, label=tstr,
            root_res=root_res, raw_root=raw_root)
        if rerr or text is None or st is None:
            return p, None, root_res, None, [rerr] if rerr else [], True
        self_res, cont_err = _check_containment(p, root_res, location=tstr,
            raw_root=raw_root)
        if cont_err is not None or self_res is None:
            return (
                p, None, root_res, self_res, [cont_err] if cont_err else [],
                True
            )
        try:
            st_res = os.stat(self_res)
            if (st.st_dev, st.st_ino) != (st_res.st_dev, st_res.st_ino):
                return p, None, root_res, self_res, [Violation(
                    "SYMLINK_REJECTED", tstr,
                    "Opened descriptor identity differs from resolved "
                    "target.")], True
        except OSError as exc:
            return p, None, root_res, self_res, [Violation(
                _eloop(exc, "TARGET_READ_ERROR"), tstr, str(exc))], True
        return p, text, root_res, self_res, [], False
    text, st, rerr = _read_utf8_text_with_stat(p, label=tstr)
    if rerr or text is None or st is None:
        return p, None, None, None, [rerr] if rerr else [], True
    try:
        self_res = p.resolve(strict=True)
        default_root = self_res.parent
        st_res = os.stat(self_res)
        if (st.st_dev, st.st_ino) != (st_res.st_dev, st_res.st_ino):
            return p, None, None, None, [Violation("SYMLINK_REJECTED", tstr,
                "Opened descriptor identity differs from resolved target."
                )], True
    except (OSError, ValueError, RuntimeError) as exc:
        return p, None, None, None, [Violation(
            _eloop(exc, "TARGET_READ_ERROR"), tstr, str(exc))], True
    root_res, root_err = _resolve_root(corpus_root, default_root=default_root)
    if root_err or root_res is None:
        return p, None, None, None, [root_err] if root_err else [], True
    self_res, cont_err = _check_containment(p, root_res, location=tstr)
    return p, text, root_res, self_res, ([cont_err] if cont_err else []), False

# --- Layer 0 & Layer 1: Lexical Intake & Strict Clean-Markdown O(n) Scanner
# ---

def _is_forbidden_char(ch: str) -> bool:
    """Return whether is forbidden char."""
    if ch == " " or ch == "\n":
        return False
    cp = ord(ch)
    return cp < 0x20 or (0x7F <= cp
        <= 0x9F) or cp in _FORBIDDEN_CPS or (0xFE00 <= cp
        <= 0xFE0F) or (0xE0100 <= cp
        <= 0xE01EF) or unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Co",
        "Cn", "Zl", "Zp", "Zs"}

def _strip_emphasis(text: str) -> str:
    """Strip emphasis."""
    return _EDGE_UNDERSCORE_RE.sub("", text.replace("*", ""))

def _has_visible_text(text: str) -> bool:
    """Return whether has visible text."""
    return any(not c.isspace() and not _is_forbidden_char(c)
        and unicodedata.category(c) not in {"Mn", "Me", "Mc"} for c
        in _strip_emphasis(text))

def _canonical_words(text: str) -> list[str]:
    """Handle canonical words."""
    return [b for t in _strip_emphasis(text).split()
        if (
            b := "".join(c for c in t if not _is_forbidden_char(c)
            and unicodedata.category(c) not in {"Mn", "Me", "Mc"}))]

def _tokens_text(tokens: Sequence[InlineToken], *, include_code: bool,
    code_as_space: bool = False) -> str:
    """Handle tokens text."""
    return "".join(
        t.text if t.kind == "TEXT" else (
            (_tokens_text(t.children, include_code=include_code,
            code_as_space=code_as_space) if t.children else t.text) if t.kind
            == "LINK" else (
                t.target if t.kind == "AUTOLINK"
                else (
                    (t.text if include_code
                    else (" " if code_as_space else "")) if t.kind == "CODE"
                    else "")
            )
        ) for t in tokens
    )

def _anchor_text(tokens: Sequence[InlineToken]) -> str:
    """Handle anchor text."""
    return "".join(
        t.text if t.kind == "CODE" else (
            _anchor_text(t.children) if (t.kind == "LINK" and t.children) else
            _strip_emphasis(t.text if t.kind in ("TEXT", "LINK")
            else (t.target if t.kind == "AUTOLINK" else ""))
        ) for t in tokens
    )

def _has_odd_bs(text: str, pos: int, floor: int = 0) -> bool:
    """Return whether has odd backslash."""
    k = pos - 1
    while k >= floor and text[k] == "\\":
        k -= 1
    return (pos - 1 - k) % 2 == 1

def _has_unescaped_rbracket(line: str, start: int) -> bool:
    """Return whether has unescaped rbracket."""
    i = start
    while i < len(line):
        if line[i] == "\\":
            i += 2
            continue
        if line[i] == "]":
            return True
        i += 1
    return False

def _scan_inline_plain(seg: str, loc: str, line_no: int,
    viols: list[Violation], links: list[ExtractedLink], *,
    inside_label: bool = False, is_line_end: bool = False,
    before_sentinel: bool = False) -> tuple[list[InlineToken], bool]:
    """Scan inline plain."""
    tokens, has_auto, pos, rstrip_len = [], False, 0, len(seg.rstrip(" "))
    for m in _INLINE_HAZARD_RE.finditer(seg):
        s, e, tok = m.start(), m.end(), m.group(0)
        if s > pos:
            tokens.append(InlineToken("TEXT", seg[pos:s], ""))
        if tok in ("<!--", "-->"):
            viols.append(Violation("HTML_COMMENT_FORBIDDEN", loc,
                f"HTML comment {tok!r} is forbidden."))
        elif m.group(1) is not None:
            url, has_auto = m.group(1), True
            if _HTML_ENTITY_RE.search(url):
                viols.append(Violation("HTML_ENTITY_FORBIDDEN", loc,
                    "HTML entity forbidden in autolink target."))
            if inside_label:
                viols.append(Violation("NESTED_LINK_FORBIDDEN", loc,
                    "Autolink nested inside link label."))
            else:
                tokens.append(InlineToken("AUTOLINK", url, url))
                links.append(ExtractedLink(url, line_no, False, False))
        elif m.group(2) is not None:
            em, has_auto = m.group(2), True
            if inside_label:
                viols.append(Violation("NESTED_LINK_FORBIDDEN", loc,
                    "Email autolink nested inside link label."))
            else:
                viols.append(Violation("AUTOLINK_FORBIDDEN", loc,
                    f"Email autolink {tok!r} is forbidden."))
                tokens.append(InlineToken("AUTOLINK", em, f"mailto:{em}"))
                links.append(ExtractedLink(f"mailto:{em}", line_no, False,
                    False))
        elif tok[0] == "<":
            if seg[s : s + 5].lower() == "<base" and (s + 5 == len(seg) or
                not seg[s + 5].isalnum()):
                viols.append(Violation("UNSAFE_HTML_BASE_TAG", loc,
                    "Raw HTML <base> tag is forbidden."))
            viols.append(Violation("RAW_HTML_FORBIDDEN", loc,
                "Raw HTML tags/declarations are forbidden."))
            tokens.append(InlineToken("TEXT", tok, ""))
        elif tok[0] == "&":
            viols.append(Violation("HTML_ENTITY_FORBIDDEN", loc,
                f"HTML entity {tok!r} forbidden outside inline code."))
            tokens.append(InlineToken("TEXT", tok, ""))
        elif tok[0] == "\\":
            if is_line_end and tok[1] == " " and e >= rstrip_len:
                viols.append(Violation("BACKSLASH_ESCAPE_FORBIDDEN", loc,
                    "Trailing backslash hard line break is forbidden."))
            elif tok[1] in _FORBIDDEN_BS_PUNCT:
                viols.append(Violation("BACKSLASH_ESCAPE_FORBIDDEN", loc,
                    f"Backslash escape {
                        tok!r} forbidden outside inline code."))
                tokens.append(InlineToken("TEXT", tok[1], ""))
            else:
                tokens.append(InlineToken("TEXT",
                    "," if tok[1] == "," else tok, ""))
        pos = e
    if pos < len(seg):
        tail = seg[pos:]
        if (is_line_end or before_sentinel
            or inside_label) and tail.endswith("\\"):
            viols.append(Violation("BACKSLASH_ESCAPE_FORBIDDEN", loc,
                "Backslash escape before delimiter or EOL is forbidden."))
            tail = tail[:-1]
        if tail:
            tokens.append(InlineToken("TEXT", tail, ""))
    return tokens, has_auto

def _scan_line_inline(line: str, line_no: int,
    loc_prefix: str) -> tuple[tuple[InlineToken, ...], list[ExtractedLink],
    list[Violation]]:
    """Sentinel-based strict O(n) inline lexer: pairs backticks, validates
    Clean-Markdown links, rejects ambiguity.
    """
    loc, viols, links = f"{loc_prefix}:{line_no}", [], []
    if "\x00" in line or "\x01" in line:
        viols.append(Violation("FORBIDDEN_INVISIBLE_OR_CONTROL_CHAR", loc,
            "Control char NUL/SOH forbidden."))
        line = line.replace("\x00", " ").replace("\x01", " ")
    # Sub-pass B1: O(n) exact backtick pairing -> `\x00C<id>\x00` (reject
    # backslash-escaped openers first)
    bt_runs = [(m.start(), m.end() - m.start()) for m
        in re.finditer(r"`+", line)]
    by_len: dict[int, list[int]] = {}
    for ir, (_, rl) in enumerate(bt_runs):
        by_len.setdefault(rl, []).append(ir)
    pos_len, code_tbl, parts, cursor, r_idx = {k: 0 for k
        in by_len}, [], [], 0, 0
    while r_idx < len(bt_runs):
        s_pos, rl = bt_runs[r_idx]
        if _has_odd_bs(line, s_pos, cursor):
            viols.append(Violation("BACKSLASH_ESCAPE_FORBIDDEN", loc,
                "Backslash-escaped backtick is forbidden."))
            r_idx += 1
            continue
        lst, p = by_len[rl], pos_len[rl]
        while p < len(lst) and lst[p] <= r_idx:
            p += 1
        pos_len[rl] = p
        if p < len(lst):
            c_idx = lst[p]
            body = line[s_pos + rl : bt_runs[c_idx][0]]
            body = (
                body[1:-1] if len(body) >= 2 and body[0] == body[-1] == " "
                and body.strip(" ") else body
            )
            parts.extend((line[cursor:s_pos], f"\x00C{len(code_tbl)}\x00"))
            code_tbl.append(body)
            cursor, r_idx = bt_runs[c_idx][0] + rl, c_idx + 1
        else:
            viols.append(Violation("UNCLOSED_INLINE_CODE", loc,
                "Unclosed inline backtick span."))
            r_idx += 1
    masked = "".join(parts) + line[cursor:]

    # Sub-pass B2: O(n) Clean-Markdown linked images & leaf links/images ->
    # `\x01L<id>\x01` / `\x01I<id>\x01`
    link_tbl: list[InlineToken] = []
    def _expand_lbl(raw_lbl: str) -> tuple[str, bool, tuple[InlineToken, ...]]:
        """Handle expand lbl."""
        out_l, has_a, kids = [], False, []
        for ip, part in enumerate(re.split(r"\x00C(\d+)\x00", raw_lbl)):
            if ip % 2 == 1:
                ct = code_tbl[int(part)]
                out_l.append(ct)
                kids.append(InlineToken("CODE", ct, ""))
            elif part:
                st, a = _scan_inline_plain(part, loc, line_no, viols, links,
                    inside_label=True, before_sentinel=True)
                has_a = has_a or a
                kids.extend(st)
                out_l.append(_tokens_text(st, include_code=True))
        return "".join(out_l), has_a, tuple(kids)

    def _emit_link(m: re.Match[str], raw_lbl: str, dest: str, *, is_img: bool,
        extra_img: str | None = None) -> str:
        """Handle emit link."""
        if _has_odd_bs(masked, m.start()) or _has_odd_bs(raw_lbl,
            len(raw_lbl)):
            viols.append(Violation("BACKSLASH_ESCAPE_FORBIDDEN", loc,
                "Backslash-escaped link/image delimiter is forbidden."))
            return m.group(0)
        if _HTML_ENTITY_RE.search(dest) or (extra_img is not None
            and _HTML_ENTITY_RE.search(extra_img)):
            viols.append(Violation("HTML_ENTITY_FORBIDDEN", loc,
                "HTML entity forbidden in link/image destination."))
        lbl_txt, has_a, kids = _expand_lbl(raw_lbl)
        idx_t = len(link_tbl)
        if extra_img is not None:
            links.append(ExtractedLink(extra_img, line_no, True, False))
            links.append(ExtractedLink(dest, line_no, False, False))
            if not _has_visible_text(lbl_txt):
                viols.append(Violation("EMPTY_OR_INVISIBLE_LINK_LABEL", loc,
                    "Linked image has empty alt label."))
            link_tbl.append(InlineToken("IMAGE", "", dest))
            return f"\x01I{idx_t}\x01"
        if is_img:
            links.append(ExtractedLink(dest, line_no, True, False))
            link_tbl.append(InlineToken("IMAGE", "", dest))
            return f"\x01I{idx_t}\x01"
        vis_ok = _has_visible_text(lbl_txt) and not has_a
        if not _has_visible_text(lbl_txt):
            viols.append(Violation("EMPTY_OR_INVISIBLE_LINK_LABEL", loc,
                "Inline link has empty/invisible label."))
        links.append(ExtractedLink(dest, line_no, False, vis_ok))
        link_tbl.append(InlineToken("LINK", lbl_txt, dest, kids))
        return f"\x01L{idx_t}\x01"

    masked = _LINKED_IMG_RE.sub(lambda m: _emit_link(m, m.group(1), m.group(3),
        is_img=False, extra_img=m.group(2)), masked)
    masked = _LEAF_LINK_RE.sub(lambda m: _emit_link(m, m.group(2), m.group(3),
        is_img=bool(m.group(1))), masked)

    # Sub-pass B3 & B4: fail closed on any residual `](` or unclosed `![`, then
    # materialize tokens
    if "](" in masked:
        has_nest = bool(re.search(
            r"\[[^\[\]]*\[|\[[^\[\]\x01]*\x01[^\[\]]*\]\(",
            masked[: masked.rfind("](") + 2]))
        code = "EMPTY_LINK_TARGET" if "]()" in masked \
            else ("NESTED_LINK_FORBIDDEN"
            if has_nest else "MALFORMED_LINK_SYNTAX")
        viols.append(Violation(code, loc,
            "Malformed, nested, titled, or multiline link syntax is "
            "forbidden."))
    elif "![" in masked and "]" not in masked[masked.find("![") + 2 :]:
        viols.append(Violation("MALFORMED_LINK_SYNTAX", loc,
            "Unclosed '![' image bracket on line."))
    tokens, pos = [], 0
    for sm in _SENTINEL_RE.finditer(masked):
        if sm.start() > pos:
            tokens.extend(_scan_inline_plain(masked[pos:sm.start()], loc,
                line_no, viols, links, is_line_end=False,
                before_sentinel=True)[0])
        tokens.append(InlineToken("CODE", code_tbl[int(sm.group(1))], "")
            if sm.group(1) is not None else link_tbl[int(sm.group(3))])
        pos = sm.end()
    if pos < len(masked):
        tokens.extend(_scan_inline_plain(masked[pos:], loc, line_no, viols,
            links, is_line_end=True)[0])
    return tuple(tokens), links, viols

def _scan_clean_markdown(text: str, *, location_prefix: str) -> CleanDocScan:
    """Two-phase LangSec scanner: Block-Before-Inline, strict O(n), fail closed
    outside Clean-Markdown.
    """
    viols: list[Violation] = []
    norm = text.replace("\r\n", "\n")
    if "\r" in norm:
        viols.append(Violation("FORBIDDEN_INVISIBLE_OR_CONTROL_CHAR",
            location_prefix, "Bare CR ('\\r') is forbidden."))
        norm = norm.replace("\r", "\n")
    lines, non_code, code_blocks, all_links = norm.split("\n"), [], [], []
    in_fence: tuple[str, int, int, str, list[str]] | None = None
    prev_blank, open_ref = True, False
    for idx, line in enumerate(lines, start=1):
        loc = f"{location_prefix}:{idx}"
        if (bad := next((c for c in line if _is_forbidden_char(c)),
            None)) is not None:
            viols.append(Violation("FORBIDDEN_INVISIBLE_OR_CONTROL_CHAR", loc,
                f"Forbidden char U+{ord(bad):04X}."))
        if in_fence is not None:
            if (m_cl := re.match(
                rf"^( {{0,3}}){
                    re.escape(in_fence[0])}{{{in_fence[1]},}}[ \t]*$", line)):
                if m_cl.group(1):
                    viols.append(Violation("INDENTED_FENCE_FORBIDDEN", loc,
                        "Indented closing fence is forbidden (start at column "
                        "0)."))
                code_blocks.append(CodeBlockSpan(in_fence[2], idx, "fenced",
                    in_fence[3], tuple(in_fence[4]), False))
                in_fence, prev_blank = None, False
            else:
                in_fence[4].append(line)
            continue
        if not line.strip(" "):
            prev_blank, open_ref = True, False
            non_code.append(ScannedLine(idx, line, ()))
            continue
        if (mf := _FENCE_TOP_RE.match(line)):
            fseq, finfo = mf.group(1), mf.group(2)
            if not (fseq[0] == "`" and "`" in finfo):
                in_fence = (fseq[0], len(fseq), idx,
                    finfo.strip(" ").split(" ")[0].lower() if finfo.strip(" ")
                    else "", [])
                open_ref, prev_blank = False, False
                continue
        if (mi := _INDENTED_FENCE_RE.match(line)) and not (mi.group(1)[0]
            == "`" and "`" in mi.group(2)):
            viols.append(Violation("INDENTED_FENCE_FORBIDDEN", loc,
                "Indented fenced code blocks are forbidden (start at column 0)"
                "."))
            open_ref, prev_blank = False, False
            continue
        lead = len(line) - len(line.lstrip(" "))
        if lead >= 4:
            viols.append(Violation("INDENTED_CODE_BLOCK_FORBIDDEN", loc,
                "4-space indented code/nesting is forbidden."))
        else:
            end_l = len(line)
            while end_l > lead and line[end_l - 1] == " ":
                end_l -= 1
            if _SETEXT_EQ_RE.match(line, lead):
                viols.append(Violation("SETEXT_HEADING_FORBIDDEN", loc,
                    "Setext underline headings are forbidden."))
                open_ref, prev_blank = False, False
                non_code.append(ScannedLine(idx, line, ()))
                continue
            if _SETEXT_DASH_RE.match(line, lead):
                if not ((end_l - lead) >= 3 and prev_blank):
                    viols.append(Violation("SETEXT_HEADING_FORBIDDEN", loc,
                        "Setext dash underline or bare dash line is "
                        "forbidden."))
                open_ref, prev_blank = False, False
                non_code.append(ScannedLine(idx, line, ()))
                continue
            if _THEMATIC_BREAK_RE.match(line):
                open_ref, prev_blank = False, False
                non_code.append(ScannedLine(idx, line, ()))
                continue
        # Strict O(n) integer-cursor container scan (zero string slicing!)
        cpos, cont_n = 0, 0
        while (mc := _CONTAINER_STEP_RE.match(line, cpos)) and mc.end() > cpos:
            cpos, cont_n = mc.end(), cont_n + 1
        had_c = cont_n > 0
        if cont_n >= 2:
            viols.append(Violation("NESTED_CONTAINER_FORBIDDEN", loc,
                "Nested blockquotes/lists are forbidden."))
        tpos = cpos
        while tpos < len(line) and line[tpos] == " ":
            tpos += 1
        m_li = _LIST_ITEM_RE.match(line)
        if (m_li and len(m_li.group(5) or "") >= 5
            and (m_li.group(6) or "")) or (had_c and tpos - cpos >= 4):
            viols.append(Violation("INDENTED_CODE_BLOCK_FORBIDDEN", loc,
                "Indented code inside list/blockquote."))
        if (had_c or lead
            >= 4) and (m_emb := _FENCE_MARK_RE.match(line, tpos)):
            if not (m_emb.group(0)[0] == "`"
                and line.find(m_emb.group(0), m_emb.end()) != -1):
                viols.append(Violation("EMBEDDED_CODE_BLOCK_FORBIDDEN", loc,
                    "Embedded fenced code inside container."))
        # Phase A ref-def check BEFORE inline backticks (`[a`]: url` &
        # multiline `\]`)
        if _REF_DEF_START_RE.match(line,
            tpos) or (open_ref and _REF_DEF_CLOSE_RE.match(line, tpos)):
            viols.append(Violation("REF_LINK_DEF_FORBIDDEN", loc,
                "Reference link definitions are forbidden."))
            open_ref, prev_blank = False, False
            continue
        is_atx = bool(_ATX_HEADING_RE.match(line, cpos if had_c else 0))
        if is_atx:
            open_ref = False
        else:
            starts_b = line.startswith("[", tpos)
            has_close_b = _has_unescaped_rbracket(line,
                tpos + (1 if starts_b else 0))
            open_ref = (open_ref and not has_close_b) or (starts_b and
                not has_close_b)
        if _SETEXT_EQ_RE.match(line, tpos) or _SETEXT_DASH_RE.match(line,
            tpos):
            viols.append(Violation("SETEXT_HEADING_FORBIDDEN", loc,
                "Setext underline headings and unseparated rules are "
                "forbidden."))
        if had_c and is_atx:
            viols.append(Violation("CONTAINER_HEADING_FORBIDDEN", loc,
                "Headings inside blockquotes or lists are forbidden."))
        elif not had_c and lead >= 1 and is_atx:
            viols.append(Violation("CONTAINER_HEADING_FORBIDDEN", loc,
                "Indented ATX headings are forbidden (start '#' at column 0)"
                "."))
        toks, l_links, l_viols = _scan_line_inline(line, idx, location_prefix)
        all_links.extend(l_links)
        viols.extend(l_viols)
        non_code.append(ScannedLine(idx, line, toks))
        prev_blank = False
    if in_fence is not None:
        code_blocks.append(CodeBlockSpan(in_fence[2], len(lines), "fenced",
            in_fence[3], tuple(in_fence[4]), True))
        viols.append(Violation("UNCLOSED_FENCE",
            f"{location_prefix}:{in_fence[2]}",
            "Unclosed fenced code block at EOF."))
    return CleanDocScan(norm, lines, non_code, code_blocks, all_links, viols)

# --- Link Verification & GFM Heading Anchors ---

def _strip_atx_close(text: str) -> str:
    """Strip ATX close."""
    s = text.strip(" ")
    t = s.rstrip("#")
    return t.rstrip(" ") if t != s and (not t or t.endswith(" ")) else s

def _parse_anchors_text(text: str, name: str) -> set[str]:
    """Parse anchors text."""
    slugs, counts, in_f = set(), {}, None
    for idx, line in enumerate(text.replace("\r\n", "\n").replace("\r",
        "\n").split("\n"), start=1):
        if in_f is not None:
            if re.match(rf"^ {{0,3}}{re.escape(in_f[0])}{{{in_f[1]},}}[ \t]*$",
                line): in_f = None
            continue
        if (mf := _CORPUS_FENCE_RE.match(line)) and not (mf.group(1)[0] == "`"
            and "`" in mf.group(2)):
            in_f = (mf.group(1)[0], len(mf.group(1)))
        elif (mh := _ATX_HEADING_RE.match(line)) and mh.group(2):
            raw = _anchor_text(_scan_line_inline(_strip_atx_close(mh.group(2)),
                idx, name)[0]).strip().lower()
            if (base := "".join("-" if c == " " else c for c in raw if c
                == " " or c in "-_" or unicodedata.category(c)[0]
                in ("L", "N"))):
                c = counts.get(base, 0)
                counts[base] = c + 1
                slugs.add(base if c == 0 else f"{base}-{c}")
    return slugs


def _collect_anchors_from_fd(
    fd: int, path: Path,
    cache: dict[Path, tuple[set[str] | None, Violation | None]]
) -> tuple[set[str] | None, Violation | None]:
    """Read anchors from an already-opened O_NOFOLLOW fd (consumes fd, zero
    re-open TOCTOU).
    """
    if path in cache:
        try:
            os.close(fd)
        except OSError:
            pass
        return cache[path]
    text, err = _read_utf8_from_fd(fd, label=f"Anchor target {path.name}",
        path_desc=str(path))
    if err or text is None:
        cache[path] = (None, err)
        return None, err
    slugs = _parse_anchors_text(text, path.name)
    cache[path] = (slugs, None)
    return slugs, None


def _collect_anchors(path: Path,
    cache: dict[Path, tuple[set[str] | None, Violation | None]], *,
    root_res: Path | None = None) -> tuple[set[str] | None, Violation | None]:
    """Handle collect anchors."""
    if path in cache:
        return cache[path]
    text, err = _read_utf8_text(path, label=f"Anchor target {path.name}",
        root_res=root_res)
    if err or text is None:
        cache[path] = (None, err)
        return None, err
    slugs = _parse_anchors_text(text, path.name)
    cache[path] = (slugs, None)
    return slugs, None

def _verify_link(
    raw_target: str, *, location: str, base_dir: Path, root_res: Path,
    self_res: Path | None,
    verify_anchors: bool,
    cache: dict[Path, tuple[set[str] | None, Violation | None]],
) -> tuple[str, Path | None, Violation | None]:
    """Verify link."""
    bad = lambda c, m: ("invalid", None, Violation(c, location, m))
    if _ASCII_CTRL_SURR_RE.search(raw_target) or any(_is_forbidden_char(c)
        for c in raw_target) or raw_target != raw_target.strip():
        return bad("INVALID_LINK_CHARACTER",
            f"Invalid/whitespace-padded link target {raw_target!r}.")
    if not raw_target:
        return bad("EMPTY_LINK_TARGET", "Link target is empty.")
    if "\\" in raw_target:
        return bad("BACKSLASH_IN_LINK",
            f"Backslash forbidden in link target {raw_target!r}.")
    if _HTML_ENTITY_RE.search(raw_target):
        return bad("HTML_ENTITY_FORBIDDEN",
            f"HTML entity forbidden in link target {raw_target!r}.")
    try:
        parsed = urlsplit(raw_target)
    except ValueError as exc:
        return bad("MALFORMED_LINK_SYNTAX",
            f"Malformed URL {raw_target!r}: {exc}")
    scheme = parsed.scheme.lower()
    if scheme in {"http", "https", "mailto"}:
        return "external", None, None
    if scheme:
        return bad("FORBIDDEN_LINK_SCHEME",
            f"Forbidden link scheme '{scheme}:'.")
    if parsed.netloc or raw_target.startswith("//"):
        return bad("PROTOCOL_RELATIVE_LINK_FORBIDDEN",
            f"Protocol-relative URL {raw_target!r}.")
    path_part, frag = unquote(parsed.path), unquote(parsed.fragment)
    if not path_part:
        if parsed.query:
            return bad("INVALID_LINK_TARGET",
                f"Query-only target {raw_target!r}.")
        if not frag or not raw_target.startswith("#"):
            return bad("EMPTY_LINK_TARGET",
                f"Empty anchor target {raw_target!r}.")
        if verify_anchors and self_res and self_res.suffix.lower() == ".md":
            anchors, aerr = _collect_anchors(self_res, cache,
                root_res=root_res)
            if aerr or anchors is None or (frag not in anchors
                and frag.lower() not in anchors):
                return "invalid", None, aerr or Violation("BROKEN_ANCHOR_FRAGM"
                    "ENT",
                    location, f"Anchor '#{frag}' not found.")
        return "anchor_only", self_res, None
    if _ASCII_CTRL_SURR_RE.search(path_part) or any(_is_forbidden_char(c)
        for c in path_part):
        return bad("INVALID_LINK_CHARACTER",
            "Decoded link path contains control/invisible char.")
    if "\\" in path_part:
        return bad("BACKSLASH_IN_LINK",
            f"Backslash forbidden in {raw_target!r}.")
    if path_part.startswith("/") or Path(path_part).is_absolute():
        return bad("ABSOLUTE_LINK_FORBIDDEN", f"Absolute link {raw_target!r}.")
    cand = base_dir / path_part
    has_sym = _has_symlink_raw(path_part, base_dir=base_dir)
    try:
        cand.resolve(strict=False).relative_to(root_res)
    except ValueError:
        return bad("SYMLINK_TRAVERSAL_ESCAPE" if has_sym
            else "PATH_TRAVERSAL_ESCAPE",
            f"Link {raw_target!r} escapes corpus root.")
    except (OSError, RuntimeError, UnicodeError) as exc:
        return bad(_eloop(exc, "BROKEN_BACKING_LINK"), str(exc))
    # Open component-by-component from base_dir with O_DIRECTORY|O_NOFOLLOW
    # BEFORE resolving strict_res
    # so sym/.. collapses and dangling in-root symlinks fail closed with
    # SYMLINK_REJECTED, and anchors
    # are read directly from this exact fd (zero re-open / path-differential
    # TOCTOU).
    fd, st, open_err = _open_reg_nofollow(
        cand, label=location, base_dir=base_dir, raw_rel=path_part,
        root_res=root_res,
        not_file_code="BACKING_LINK_NOT_FILE",
        not_found_code="BROKEN_BACKING_LINK",
    )
    if open_err is not None or fd is None or st is None:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        return "invalid", None, open_err or Violation("BROKEN_BACKING_LINK",
            location, f"Failed to open {raw_target!r}")
    close_fd = True
    try:
        try:
            strict_res = cand.resolve(strict=True)
            strict_res.relative_to(root_res)
            st_res = os.stat(strict_res)
            if (st.st_dev, st.st_ino) != (st_res.st_dev, st_res.st_ino):
                return bad("SYMLINK_REJECTED",
                    f"Link {
                        raw_target!r} descriptor differs from resolved path.")
        except FileNotFoundError:
            return bad("BROKEN_BACKING_LINK",
                f"Missing backing file: {raw_target!r}")
        except ValueError:
            return bad("SYMLINK_TRAVERSAL_ESCAPE",
                f"Resolved link {raw_target!r} escapes corpus root.")
        except (OSError, RuntimeError, UnicodeError) as exc:
            return bad(_eloop(exc, "BROKEN_BACKING_LINK"), str(exc))
        if verify_anchors and frag and strict_res.suffix.lower() == ".md":
            close_fd = False
            anchors, aerr = _collect_anchors_from_fd(fd, strict_res, cache)
            if aerr or anchors is None or (frag not in anchors
                and frag.lower() not in anchors):
                return "invalid", None, aerr or Violation("BROKEN_ANCHOR_FRAGM"
                    "ENT",
                    location,
                    f"Anchor '#{frag}' not found in {strict_res.name}.")
    finally:
        if close_fd:
            try:
                os.close(fd)
            except OSError:
                pass
    return ("self" if self_res and strict_res == self_res
        else "relative"), strict_res, None

def _verify_all_links(items: Sequence[tuple[str, str, bool]], *,
    base_dir: Path, root_res: Path, self_res: Path | None,
    verify_anchors: bool, viols: list[Violation], target_loc: str) -> dict[str,
    Any]:
    """Verify all links."""
    cache, rel_c, ext_c, self_c, distinct = {}, 0, 0, 0, set()
    for raw_t, lloc, counts_b in items:
        kind, tp, lerr = _verify_link(raw_t, location=lloc, base_dir=base_dir,
            root_res=root_res, self_res=self_res,
            verify_anchors=verify_anchors, cache=cache)
        if lerr:
            viols.append(lerr)
        elif kind == "external":
            ext_c += 1
        elif kind == "self":
            self_c += 1
        elif kind == "relative" and tp:
            rel_c += 1
            if counts_b:
                distinct.add(tp.relative_to(root_res).as_posix())
    if not distinct:
        viols.append(Violation("MISSING_BACKING_LINKS", target_loc,
            "Review requires >= 1 visible relative backing-corpus link."))
    return {"relative_checked": rel_c,
        "distinct_backing_files": sorted(distinct), "external_skipped": ext_c,
        "self_links": self_c}

# --- Caveats, `certifies_zero_unknowns`, Packing, & Cap Evaluation ---

def _has_czu_true(text: str, scan: CleanDocScan | None = None) -> bool:
    """Return whether has certifies_zero_unknowns true."""
    def _chk(s: str) -> bool:
        """Handle chk."""
        flat = " ".join(_strip_emphasis(
            " ".join(re.sub(r"^(?:[ \t]*>)+[ \t]*", "", ln).rstrip("\\")
            for ln in s.split("\n"))).split())
        return bool(_CERTIFIES_TRUE_RE.search(flat)
            or _CERTIFIES_TRUE_RE.search(flat.replace("`", "")))
    if _chk(html.unescape(text.replace("\r\n", "\n").replace("\r", "\n"))):
        return True
    if scan is not None:
        unwrapped = "\n".join(_tokens_text(sl.tokens, include_code=True,
            code_as_space=False) for sl in scan.non_code_lines)
        if _chk(unwrapped):
            return True
    return False

def _is_substantive_caveat(visible_text: str) -> tuple[bool, int]:
    """Return whether is substantive caveat."""
    cleaned_lines = []
    for ln in _CERTIFIES_FALSE_RE.sub(" ", visible_text).split("\n"):
        s = " ".join(_strip_emphasis(
            re.sub(r"^ *(?:(?:> *|(?:[-*+]|[0-9]{1,9}[.)]) +)*)", "",
            ln)).split())
        pos, n_s = 0, len(s)
        while pos < n_s and s[pos] in " :-":
            pos += 1
        while (m_ep := _EPISTEMIC_PREFIX_LOOP_RE.match(s, pos)):
            pos = m_ep.end()
            while pos < n_s and s[pos] in " :-":
                pos += 1
        cleaned_lines.append(s[pos:])
    no_flag = "\n".join(cleaned_lines)
    stripped = _strip_emphasis(no_flag)
    ascii_clean = " ".join(re.sub(r"[^A-Za-z0-9/]+", " ",
        stripped).strip().lower().split())
    uni_clean = " ".join(re.sub(r"[^\w/]+", " ",
        stripped).strip().lower().split())
    if uni_clean in _CAVEAT_STUB_PHRASES or (ascii_clean
        and (ascii_clean in _CAVEAT_STUB_PHRASES
        or _CAVEAT_DENIAL_RE.match(ascii_clean))):
        return False, 0
    filtered_uni = _CAVEAT_CJK_DENIAL_INLINE_RE.sub(" ",
        _CAVEAT_DENIAL_INLINE_RE.sub(" ",
        _CAVEAT_PH_STRIP_RE.sub(" ", uni_clean)))
    filtered_ascii = _CAVEAT_DENIAL_INLINE_RE.sub(" ",
        _CAVEAT_PH_STRIP_RE.sub(" ", stripped))
    filtered_cjk = _CAVEAT_CJK_DENIAL_INLINE_RE.sub(" ", stripped)
    words = [w for w in re.findall(r"[^\W_]{2,}", filtered_uni) if w
        not in _CAVEAT_STUB_WORDS]
    cjk_n = len(_CJK_OR_NOSPACE_RE.findall(filtered_cjk))
    wc = len(_canonical_words(no_flag))
    if cjk_n >= 12:
        has_epistemic = bool(_CAVEAT_CJK_EPISTEMIC_RE.search(filtered_cjk)
            or _CAVEAT_EPISTEMIC_RE.search(filtered_ascii))
        return has_epistemic, (cjk_n if has_epistemic else 0)
    if len(words) < 3:
        return False, (0 if wc >= 3 else wc)
    if not _CAVEAT_EPISTEMIC_RE.search(filtered_ascii):
        return False, 0
    return True, wc

def _strip_parens_linear(text: str) -> str:
    """Strip parens linear."""
    stack, spans = [], []
    for i, ch in enumerate(text):
        if ch == "(":
            stack.append(i)
        elif ch == ")" and stack:
            s = stack.pop()
            if not stack:
                spans.append((s, i + 1))
    if not spans:
        return text
    out, cur = [], 0
    for s, e in spans:
        out.extend((text[cur:s], " "))
        cur = e
    return "".join(out) + text[cur:]

def _analyze_packing(raw_item: str, pack_vis: str, *, location: str,
    reject_packed: bool, max_semi: int | None) -> tuple[list[Violation],
    list[Advisory]]:
    """Handle analyze packing."""
    viols = []
    advs = []
    vis = _strip_emphasis(pack_vis)
    raw_lines = raw_item.split("\n")
    has_tbl = len(raw_lines) >= 2 and bool(_detect_gfm_tables(
        [ScannedLine(k, ln, ()) for k, ln in enumerate(raw_lines, 1)]))
    for cond, code, msg in (
        (bool(_HTML_STUFF_RE.search(vis)), "PACKED_ITEM_STUFFING",
        "HTML break stuffing inside item."),
        (bool(_BULLET_GLYPH_RE.search(vis) or _ML_LIST_RE.search(raw_item)),
        "BULLET_STUFFING", "Bullet/list stuffing inside item."),
        (bool(_ML_BQ_RE.search(raw_item)), "BLOCKQUOTE_IN_SUMMARY_FORBIDDEN",
        "Blockquote inside summary item."),
        (bool(_MULTI_PARA_RE.search(raw_item)),
        "MULTI_PARAGRAPH_ITEM_STUFFING", "Multi-paragraph break inside item."),
        (any(ln.endswith("  ") for ln in raw_lines[:-1]),
        "HARD_LINE_BREAK_FORBIDDEN",
        "Two-space hard line break inside summary item is forbidden."),
        (has_tbl, "TABLE_IN_SUMMARY_FORBIDDEN",
        "GFM table inside summary item is forbidden."),
        (any(_ATX_HEADING_RE.match(s) or _THEMATIC_BREAK_RE.match(s) for s
        in raw_lines), "PACKED_ITEM_STUFFING",
        "Embedded heading/rule inside item/title."),
    ):
        if cond:
            viols.append(Violation(code, location, msg))
    no_p = _strip_parens_linear(vis)
    semi = no_p.count(";")
    if max_semi is not None and semi > max_semi:
        viols.append(Violation("PACKED_SEMICOLON_STUFFING", location,
            f"Item has {semi} semicolons (cap: {max_semi})."))
    elif reject_packed and semi >= 2:
        viols.append(Violation("PACKED_SEMICOLON_STUFFING", location,
            f"Item packs {semi} semicolons."))
    elif not reject_packed and max_semi is None and semi >= 2:
        advs.append(Advisory("COMPOUND_ITEM_NOTICE", location,
            (
                f"Item contains { semi} top-level semicolons; enable "
                "--reject-packed-items or --max-semicolons-per-item to "
                "fail closed."
            )))
    if reject_packed:
        if (_ENUM_A_RE.search(vis)
            and _ENUM_B_RE.search(
                vis)) or len(_NUM_TOK_RE.findall(
                    vis)) >= 2 or _NUM_AFTER_PUNCT_RE.search(vis):
            viols.append(Violation("PACKED_ENUMERATION_STUFFING", location,
                "Enumerated sub-clauses packed into one item."))
        if len(_PIPE_STUFF_RE.findall(
            no_p)) >= 2 or len(_MIDDOT_RE.findall(no_p)) >= 2:
            viols.append(Violation("PACKED_PIPE_STUFFING", location,
                "Pipe/middot clauses packed into one item."))
    return viols, advs

def _eval_caps(role: str, title: str, cc: int, fc: int, uc: int,
    budget: ReviewBudget, viols: list[Violation], *,
    line: int | None = None) -> dict[str, Any]:
    """Handle eval caps."""
    within = True
    for cnt, cap, mc, cc_c, lbl in ((cc, budget.max_categories,
        "MISSING_CATEGORIES", "CATEGORY_CAP_EXCEEDED", "Categories"),
        (fc, budget.max_facts, "MISSING_FACTS", "FACT_CAP_EXCEEDED", "Facts")):
        if cnt == 0:
            within = False
            viols.append(Violation(mc, title, f"Missing {lbl}."))
        elif cnt > cap:
            within = False
            viols.append(Violation(cc_c, title, f"{lbl} {cnt} > {cap}."))
    if uc > budget.max_universals:
        within = False
        viols.append(Violation("UNIVERSAL_CAP_EXCEEDED", title,
            f"Universals {uc} > {budget.max_universals}."))
    out: dict[str, Any] = {"role": role, "title": title}
    if line is not None:
        out["line"] = line
    out.update({"categories_count": cc, "facts_count": fc,
        "candidate_universals_count": uc, "within_budget": within})
    return out

# --- `check_markdown_review` ---

def _heading_variants(tokens: Sequence[InlineToken]) -> tuple[str, str]:
    """Handle heading variants."""
    return " ".join(_strip_emphasis(
        _tokens_text(tokens,
        include_code=True)).split()), " ".join(_strip_emphasis(
            _tokens_text(tokens, include_code=False,
            code_as_space=True)).split())

def _extract_heading(sl: ScannedLine) -> tuple[int, str, str] | None:
    """Extract heading."""
    if not (mh := _ATX_HEADING_RE.match(sl.raw)):
        return None
    return len(mh.group(
        1)), *_heading_variants(_scan_line_inline(
            _strip_atx_close(mh.group(2) or ""), sl.line_no, "h")[0])

def _is_link_footer(line_raw: str) -> bool:
    """Return whether is link footer."""
    if not (m := _LINK_FOOTER_LABEL_RE.match(line_raw.lstrip(" "))):
        return False
    lc = 0
    for t in _scan_line_inline(line_raw.lstrip(" ")[m.end():], 0, "footer")[0]:
        if t.kind == "LINK":
            if len(_canonical_words(t.text)) > MAX_FOOTER_LINK_LABEL_WORDS:
                return False
            lc += 1
        elif t.kind != "TEXT" or re.sub(r"[|·,;:\s/()-]+", "",
            _strip_emphasis(t.text)):
            return False
    return lc >= 1

def _extract_md_caveat(scan: CleanDocScan,
    summary_lns: set[int]) -> tuple[dict[str, Any], list[Violation]]:
    """Extract Markdown caveat."""
    viols, cert_true = [], _has_czu_true(scan.normalized_text, scan)
    if cert_true:
        viols.append(Violation("CERTIFIES_ZERO_UNKNOWNS_TRUE", "document",
            "Document asserts 'certifies_zero_unknowns: true'."))
    code_lns = {ln for cb in scan.code_blocks for ln
        in range(cb.start_line, cb.end_line + 1)}
    ordered = [sl for sl in scan.non_code_lines if sl.line_no
        not in summary_lns]
    cert_false = any(_CERTIFIES_FALSE_RE.search(
        _strip_emphasis(_tokens_text(sl.tokens, include_code=True))) for sl
        in ordered)
    seen, parts, i = False, [], 0
    while i < len(ordered):
        sl = ordered[i]
        if (h := _extract_heading(
            sl)) is not None and _WWCS_HEADING_RE.match(h[1]):
            seen, j, skip_other = True, i + 1, False
            while j < len(ordered) and _extract_heading(ordered[
                j]) is None and not _THEMATIC_BREAK_RE.match(ordered[j].raw):
                ln_raw = ordered[j].raw
                if not ln_raw.strip(" "):
                    skip_other = False
                else:
                    unw = _tokens_text(ordered[j].tokens, include_code=True)
                    norm_ln = " ".join(_strip_emphasis(
                        re.sub(r"^ *(?:(?:> *|(?:[-*+]|[0-9]{1,9}[.)]) +)*)",
                        "", unw)).split())
                    if (m_w := _WWCS_INLINE_RE.match(
                        ln_raw)) or re.match(r"^what +we +cannot +say *:",
                        norm_ln, re.I | re.A):
                        skip_other = False
                        parts.append(_tokens_text(
                            _scan_line_inline(m_w.group(2), ordered[j].line_no,
                            "caveat")[0], include_code=True) if m_w
                            else re.sub(r"^what +we +cannot +say *: *", "",
                            norm_ln, flags=re.I | re.A))
                    elif _OTHER_EPISTEMIC_LINE_RE.match(norm_ln):
                        skip_other = True
                    elif not skip_other:
                        parts.append(unw)
                j += 1
            i = j
        elif (m_in := _WWCS_INLINE_RE.match(sl.raw)):
            seen, m_ind, prev_ln = True, len(m_in.group(1)), sl.line_no
            parts.append(_tokens_text(
                _scan_line_inline(m_in.group(2), sl.line_no, "caveat")[0],
                include_code=True))
            j = i + 1
            while j < len(ordered):
                nxt = ordered[j]
                if nxt.line_no != prev_ln + 1 or nxt.line_no in code_lns \
                    or not nxt.raw.strip(" ") \
                        or _extract_heading(nxt) is not None \
                        or _THEMATIC_BREAK_RE.match(nxt.raw) \
                        or nxt.raw.lstrip(" ").startswith(">") \
                        or (
                            (m_li := _LIST_ITEM_RE.match(nxt.raw))
                            and len(m_li.group(1)) <= m_ind
                        ):
                    break
                parts.append(_tokens_text(nxt.tokens, include_code=True))
                prev_ln, j = nxt.line_no, j + 1
            i = j
        else:
            i += 1
    sub_ok, wc = _is_substantive_caveat("\n".join(parts))
    if not cert_false:
        viols.append(Violation("MISSING_CERTIFIES_ZERO_UNKNOWNS_FALSE",
            "document",
            "Visible 'certifies_zero_unknowns: false' missing outside summary "
            "blocks."))
    if not seen:
        viols.append(Violation("MISSING_WHAT_WE_CANNOT_SAY", "document",
            "Required 'What We Cannot Say' caveat missing."))
    elif not sub_ok:
        viols.append(Violation("EMPTY_OR_STUB_CAVEAT", "What We Cannot Say",
            "'What We Cannot Say' is empty or stub/denial text."))
    return {"what_we_cannot_say_present": seen and sub_ok,
        "what_we_cannot_say_word_count": wc,
        "certifies_zero_unknowns_false_present": cert_false,
        "certifies_zero_unknowns_true_detected": cert_true}, viols

def check_markdown_review(
    path: str | Path, *, max_facts: int, max_categories: int,
    max_universals: int,
    allow_single_layer: bool = False, corpus_root: str | Path | None = None,
    reject_packed_items: bool = False,
    max_semicolons_per_item: int | None = None, verify_anchors: bool = False,
) -> dict[str, Any]:
    """Check markdown review and return validation results."""
    budget = _validate_review_args(max_facts, max_categories, max_universals,
        allow_single_layer, reject_packed_items, max_semicolons_per_item,
        verify_anchors)
    fkw = (budget, allow_single_layer, reject_packed_items,
        max_semicolons_per_item)
    doc_path, text, root_res, self_res, viols, fatal = _open_review_target(
        path, corpus_root
    )
    if fatal or doc_path is None or text is None or root_res is None:
        return _fail_review("check-markdown", str(path), *fkw, viols)
    scan = _scan_clean_markdown(text, location_prefix=doc_path.name)
    viols.extend(scan.violations)
    advs, blocks_raw, summary_lns = [], [], set()
    cur_blk: dict[str, Any] | None = None
    cur_bkt: str | None = None
    cur_item: dict[str, Any] | None = None
    saw_blank = after_footer = after_sep = False
    sep_ep_ln = -10
    v = lambda c, l, m: viols.append(Violation(c, l, m))
    match_bkt = lambda fs, ps: next(((bn, s) for s in (fs, ps) for bn,
        pat in _BUCKET_PATTERNS if pat.match(s)), None)

    def _finish_item() -> None:
        """Handle finish item."""
        nonlocal cur_item, saw_blank
        if cur_item and cur_blk and cur_bkt:
            loc, vis_j, full_j = f"{cur_blk[
                'title']} / {cur_bkt}[{cur_item[
                    'idx']}] (line {cur_item[
                        'line']})", " ".join(cur_item[
                            "vis"]), " ".join(cur_item["full"])
            if not _has_visible_text(full_j):
                v("EMPTY_SUMMARY_ITEM", loc,
                    "Summary item has no visible text.")
            iv, ia = _analyze_packing("\n".join(cur_item["raw"]), vis_j,
                location=loc, reject_packed=reject_packed_items,
                max_semi=max_semicolons_per_item)
            viols.extend(iv)
            advs.extend(ia)
            cur_item, saw_blank = None, False

    def _finish_block() -> None:
        """Handle finish block."""
        nonlocal cur_blk, cur_bkt, after_footer
        _finish_item()
        if cur_blk:
            for bn, decl in cur_blk["decl"].items():
                if decl is not None and decl != len(cur_blk["counts"][bn]):
                    v("DECLARED_COUNT_MISMATCH", f"{cur_blk['title']} / {bn}",
                        f"Declared ({
                            decl}) but found {len(cur_blk['counts'][bn])}.")
            blocks_raw.append(cur_blk)
            cur_blk = cur_bkt = None
            after_footer = False

    def _open_bkt(bn: str, ms: str, ln: int) -> None:
        """Open bkt."""
        nonlocal cur_bkt
        assert cur_blk is not None
        summary_lns.add(ln)
        _finish_item()
        if bn in cur_blk["seen"]:
            v("DUPLICATE_BUCKET_SUBSECTION", f"{cur_blk['title']} (line {ln})",
                f"Duplicate '{bn}' bucket.")
        cur_blk["seen"].add(bn)
        cur_bkt = bn
        if (mc := _TRAILING_COUNT_RE.search(ms)):
            if len(mc.group(1)) > MAX_CLI_INT_DIGITS:
                v("DECLARED_COUNT_INVALID", f"{doc_path.name}:{ln}",
                    "Bucket count > 18 digits.")
            else:
                cur_blk["decl"][bn] = int(mc.group(1), 10)

    cb_idx = 0
    def _drain_fences(before_ln: int) -> None:
        """Handle drain fences."""
        nonlocal cb_idx
        while (
            cb_idx < len(scan.code_blocks)
            and scan.code_blocks[cb_idx].start_line < before_ln
        ):
            cb = scan.code_blocks[cb_idx]
            if cur_blk is not None:
                v("FENCED_BLOCK_IN_SUMMARY",
                    f"{doc_path.name}:{cb.start_line}",
                    "Fenced code block inside summary block.")
            elif after_sep:
                v("POST_SEPARATOR_SMUGGLING",
                    f"{doc_path.name}:{cb.start_line}",
                    "Fenced code block smuggled after summary separator.")
            cb_idx += 1

    for sl in scan.non_code_lines:
        ln, raw = sl.line_no, sl.raw
        _drain_fences(ln)
        if not raw.strip(" "):
            saw_blank = saw_blank or (cur_item is not None)
            sep_ep_ln = -10
            continue
        if (h := _extract_heading(sl)) is not None:
            lvl, fs, ps = h
            if lvl <= 2:
                after_sep = False
                sep_ep_ln = -10
                _finish_block()
                role = "executive_summary" if (_EXEC_SUMMARY_RE.match(fs)
                    or _EXEC_SUMMARY_RE.match(ps)) else ("layer_summary"
                    if (_LAYER_HEADING_RE.match(fs)
                    or _LAYER_HEADING_RE.match(ps)) else None)
                if role:
                    cur_blk = {"role": role, "title": fs or ps, "line": ln,
                        "seen": set(), "decl": {},
                        "counts": {"categories": [], "facts": [],
                        "candidate_universals": []}}
                    summary_lns.add(ln)
                continue
            mb = match_bkt(fs, ps)
            if cur_blk:
                if after_footer:
                    v("POST_FOOTER_SMUGGLING", f"{doc_path.name}:{ln}",
                        "Subheading after link footer.")
                if mb:
                    _open_bkt(mb[0], mb[1], ln)
                else:
                    summary_lns.add(ln)
                    _finish_item()
                    v("UNRECOGNIZED_SUMMARY_SUBHEADING",
                        f"{doc_path.name}:{ln}",
                        f"Unrecognized subheading '{fs}'.")
                    cur_bkt = None
            else:
                if after_sep:
                    v("POST_SEPARATOR_SMUGGLING", f"{doc_path.name}:{ln}",
                        "Subheading after separator.")
                    sep_ep_ln = -10
                if mb:
                    v("UNACCOUNTED_SUMMARY_ITEM", f"{doc_path.name}:{ln}",
                        f"Summary bucket '{
                            fs}' outside Executive/Layer heading.")
            continue
        if _THEMATIC_BREAK_RE.match(raw):
            if cur_blk:
                _finish_block()
                after_sep = True
            sep_ep_ln = -10
            continue
        sbq = re.sub(r"^(?: *>)+ *", "", raw)
        fl, pl = _heading_variants(_scan_line_inline(sbq, ln, "b")[0] if sbq
            != raw else sl.tokens)
        if any(m in sbq for m
            in ("**", "__", "*",
            "_")) and not _LIST_ITEM_RE.match(sbq) and (mb_in := match_bkt(fl,
            pl)):
            if cur_blk and not raw.lstrip(" ").startswith(">"):
                if after_footer:
                    v("POST_FOOTER_SMUGGLING", f"{doc_path.name}:{ln}",
                        "Bucket after link footer.")
                _open_bkt(mb_in[0], mb_in[1], ln)
            else:
                v("UNACCOUNTED_SUMMARY_ITEM", f"{doc_path.name}:{ln}",
                    f"Summary bucket '{
                        fl}' outside valid Executive/Layer block.")
            continue
        if not cur_blk:
            if after_sep:
                if (
                    _WWCS_INLINE_RE.match(raw)
                    or _EPISTEMIC_BULLET_RE.match(raw)
                ):
                    sep_ep_ln = ln
                elif _CERTIFIES_FALSE_ONLY_RE.match(raw):
                    sep_ep_ln = -10
                elif (
                    ln == sep_ep_ln + 1 and not _LIST_ITEM_RE.match(raw) and
                    not raw.lstrip(" ").startswith(">")
                ):
                    sep_ep_ln = ln
                else:
                    v("POST_SEPARATOR_SMUGGLING", f"{doc_path.name}:{ln}",
                        "Content smuggled after summary separator.")
                    sep_ep_ln = -10
            continue
        summary_lns.add(ln)
        if raw.lstrip(" ").startswith(">"):
            v("BLOCKQUOTE_IN_SUMMARY_FORBIDDEN", f"{doc_path.name}:{ln}",
                "Blockquote inside summary block.")
            continue
        if after_footer:
            v("POST_FOOTER_SMUGGLING", f"{doc_path.name}:{ln}",
                "Content after summary link footer.")
            continue
        if _is_link_footer(raw) and cur_blk["seen"]:
            _finish_item()
            cur_bkt, after_footer = None, True
            continue
        if not cur_bkt:
            v("UNSTRUCTURED_BUCKET_CONTENT", f"{doc_path.name}:{ln}",
                "Disallowed content in summary block.")
            continue
        m_li = _LIST_ITEM_RE.match(raw)
        if m_li and len(m_li.group(1)) <= 3 and (cur_item is None
            or len(m_li.group(1)) <= cur_item["indent"]):
            _finish_item()
            body = m_li.group(6) or ""
            itoks = _scan_line_inline(body, ln, doc_path.name)[0]
            cur_item = {"idx": len(cur_blk["counts"][cur_bkt]) + 1, "line": ln,
                "indent": len(m_li.group(1)), "subs": 0, "raw": [body],
                "vis": [
                    _tokens_text(itoks, include_code=False,
                    code_as_space=True)],
                    "full": [_tokens_text(itoks, include_code=True)]}
            cur_blk["counts"][cur_bkt].append(cur_item)
        elif m_li and cur_item and len(m_li.group(1)) > cur_item["indent"]:
            sub = m_li.group(6) or ""
            if (
                cur_bkt == "candidate_universals" and cur_item["subs"] == 0
                and _LABELED_SUBBULLET_RE.match(sub)
            ):
                cur_item["subs"] += 1
                cur_item["raw"].append(sub)
                stoks = _scan_line_inline(sub, ln, doc_path.name)[0]
                cur_item["vis"].append(_tokens_text(stoks, include_code=False,
                    code_as_space=True))
                cur_item["full"].append(_tokens_text(stoks, include_code=True))
            else:
                v("BULLET_STUFFING", f"{doc_path.name}:{ln}",
                    f"Nested sub-bullet stuffing inside '{cur_bkt}'.")
        elif cur_item:
            if saw_blank:
                v("MULTI_PARAGRAPH_ITEM_STUFFING", f"{doc_path.name}:{ln}",
                    "Multi-paragraph continuation inside item.")
                saw_blank = False
            cur_item["raw"].append(raw.lstrip(" "))
            cur_item["vis"].append(_tokens_text(sl.tokens, include_code=False,
                code_as_space=True))
            cur_item["full"].append(_tokens_text(sl.tokens, include_code=True))
        else:
            v("UNSTRUCTURED_BUCKET_CONTENT", f"{doc_path.name}:{ln}",
                f"Unbulleted prose inside '{cur_bkt}'.")
    _drain_fences(len(scan.lines) + 2)
    _finish_block()
    exec_c = sum(1 for b in blocks_raw if b["role"] == "executive_summary")
    layer_c = len(blocks_raw) - exec_c
    breps = [_eval_caps(b["role"], b["title"], len(b["counts"]["categories"]),
        len(b["counts"]["facts"]), len(b["counts"]["candidate_universals"]),
        budget, viols, line=b["line"]) for b in blocks_raw]
    if exec_c != 1:
        v("MISSING_EXECUTIVE_SUMMARY" if exec_c == 0
            else "MULTIPLE_EXECUTIVE_SUMMARIES", "document",
            f"Expected 1 Executive Summary, found {exec_c}.")
    if layer_c == 0 and not allow_single_layer:
        v("INSUFFICIENT_LAYERS", "document",
            "Layered review requires >= 1 Layer Summary (or "
            "--allow-single-layer).")
    lsum = _verify_all_links([
        (l.raw_target, f"{doc_path.name}:{l.line_no}", l.counts_as_backing)
        for l in scan.links],
        base_dir=(self_res.parent if self_res else root_res),
        root_res=root_res, self_res=self_res, verify_anchors=verify_anchors,
        viols=viols, target_loc="document")
    cav, c_viols = _extract_md_caveat(scan, summary_lns)
    viols.extend(c_viols)
    return _build_review_report("check-markdown", str(self_res or doc_path),
        *fkw, breps, exec_c, layer_c, lsum, cav, viols, advs)

# --- Strict JSON Parser, `check_json_data`, & `check_json_review` ---

def _parse_json_strict(text: str) -> Any:
    """Parse JSON strict."""
    depth, in_str, esc = 0, False, False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > MAX_JSON_NESTING_DEPTH:
                raise ValueError(f"JSON nesting depth exceeds {
                    MAX_JSON_NESTING_DEPTH}.")
        elif ch in "}]":
            depth = max(0, depth - 1)
    def _no_const(tok: str) -> NoReturn:
        """Handle no const."""
        raise ValueError(f"Non-finite JSON constant {tok!r}.")
    def _sfloat(tok: str) -> float:
        """Handle sfloat."""
        val = float(tok)
        if not math.isfinite(val):
            raise ValueError(f"Non-finite/overflow float {tok!r}.")
        return val
    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        """Handle no dups."""
        obj: dict[str, Any] = {}
        for k, val in pairs:
            if k in obj:
                raise ValueError(f"Duplicate JSON object key {k!r}.")
            obj[k] = val
        return obj
    parsed = json.loads(text, parse_constant=_no_const, parse_float=_sfloat,
        object_pairs_hook=_no_dups)
    stack = [parsed]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if "\x00" in cur or any(0xD800 <= ord(c) <= 0xDFFF for c in cur):
                raise ValueError("NUL byte or lone UTF-16 surrogate in JSON "
                    "string.")
        elif isinstance(cur, list):
            stack.extend(cur)
        elif isinstance(cur, dict):
            for k, val in cur.items():
                stack.extend((k, val))
    return parsed

def check_json_data(
    data: Any, *, corpus_root: str | Path, max_facts: int, max_categories: int,
    max_universals: int,
    allow_single_layer: bool = False, reject_packed_items: bool = False,
    max_semicolons_per_item: int | None = None,
    target_label: str = "<in-memory-json>", self_path: Path | None = None,
    pre_violations: Sequence[Violation] = (),
) -> dict[str, Any]:
    """Check JSON data and return validation results."""
    budget = _validate_review_args(max_facts, max_categories, max_universals,
        allow_single_layer, reject_packed_items, max_semicolons_per_item)
    fkw = (budget, allow_single_layer, reject_packed_items,
        max_semicolons_per_item)
    viols, advs = list(pre_violations), []
    v = lambda c, l, m: viols.append(Violation(c, l, m))
    root_res, root_err = _resolve_root(corpus_root, default_root=None)
    if root_err or root_res is None:
        return _fail_review("check-json", target_label, *fkw,
            viols + ([root_err] if root_err else []))
    if not isinstance(data, dict):
        return _fail_review("check-json", target_label, *fkw,
            viols
            + [
                Violation("INVALID_JSON_ROOT", target_label,
                "JSON root must be an object.")])
    collected_links, cert_true = [], False

    def _chk_keys(obj: dict[str, Any], allow: frozenset[str],
        pfx: str) -> None:
        """Handle chk keys."""
        for k in obj:
            if not isinstance(k, str):
                v("INVALID_FIELD_TYPE", f"{pfx}{k!r}",
                    "JSON object keys must be strings.")
                continue
            if "\x00" in k or any(_is_forbidden_char(c) for c in k):
                v("FORBIDDEN_INVISIBLE_OR_CONTROL_CHAR", f"{pfx}{k!r}",
                    "Forbidden char in JSON key.")
            if k not in allow:
                v("UNKNOWN_JSON_FIELD", f"{pfx}{k}",
                    f"Unknown JSON field {k!r}.")

    def _scan_jstr(val: Any, loc: str, *, single_line: bool = False,
        check_pack: bool = True, counts_b: bool = True,
        err_code: str = "EMPTY_SUMMARY_ITEM") -> str | None:
        """Scan jstr."""
        nonlocal cert_true
        if not isinstance(val, str):
            v("INVALID_FIELD_TYPE", loc, f"'{loc}' must be a string.")
            return None
        if single_line and ("\n" in val or "\r" in val):
            v("PACKED_ITEM_STUFFING", loc, "Title must be single-line.")
        sc = _scan_clean_markdown(val, location_prefix=loc)
        viols.extend(sc.violations)
        if _has_czu_true(val, sc):
            cert_true = True
            v("CERTIFIES_ZERO_UNKNOWNS_TRUE", loc,
                "Forbidden 'certifies_zero_unknowns: true'.")
        if sc.code_blocks:
            v("FENCED_BLOCK_IN_SUMMARY", loc,
                "Fenced code blocks forbidden in JSON fields.")
        collected_links.extend((lnk.raw_target, f"{loc}:{lnk.line_no}",
            lnk.counts_as_backing and counts_b) for lnk in sc.links)
        pack_vis = " ".join(_tokens_text(sl.tokens, include_code=False,
            code_as_space=True) for sl in sc.non_code_lines)
        full_vis = "\n".join(_tokens_text(sl.tokens, include_code=True) for sl
            in sc.non_code_lines)
        if check_pack:
            iv, ia = _analyze_packing(sc.normalized_text, pack_vis,
                location=loc, reject_packed=reject_packed_items,
                max_semi=max_semicolons_per_item)
            viols.extend(iv)
            advs.extend(ia)
        if err_code and not _has_visible_text(full_vis):
            v(err_code, loc, f"'{loc}' has no visible text.")
        return full_vis

    def _add_links(val: Any, loc: str) -> None:
        """Handle add links."""
        nonlocal cert_true
        if val is None:
            return
        if not isinstance(val, list):
            v("INVALID_FIELD_TYPE", loc, "'backing_links' must be a list.")
            return
        for idx, e in enumerate(val):
            if not isinstance(e, str):
                v("INVALID_LINK_ENTRY", f"{loc}[{idx}]",
                    "backing_links entry must be string.")
            else:
                if _has_czu_true(e):
                    cert_true = True
                    v("CERTIFIES_ZERO_UNKNOWNS_TRUE", f"{loc}[{idx}]",
                        "Forbidden certifies_zero_unknowns: true.")
                collected_links.append((e, f"{loc}[{idx}]", True))

    _chk_keys(data, _JSON_ROOT_KEYS, "")
    if "schema" in data and data["schema"] != INPUT_JSON_SCHEMA:
        v("INVALID_JSON_SCHEMA", "schema", f"Expected {INPUT_JSON_SCHEMA!r}.")
    if "title" in data:
        _scan_jstr(data["title"], "title", single_line=True, counts_b=False)
    _add_links(data.get("backing_links"), "backing_links")
    for ok in ("what_we_can_falsify", "what_we_cannot_falsify"):
        if ok in data:
            ov = data[ok]
            if isinstance(ov, str):
                _scan_jstr(ov, ok, check_pack=False, counts_b=False,
                    err_code="INVALID_FIELD_TYPE")
            elif isinstance(ov,
                list) and ov and all(isinstance(x, str) for x in ov):
                for j, x in enumerate(ov):
                    _scan_jstr(x, f"{ok}[{j}]", check_pack=False,
                        counts_b=False, err_code="INVALID_FIELD_TYPE")
            else:
                v("INVALID_FIELD_TYPE", ok,
                    f"{ok} must be non-empty string or list of strings.")

    czu_ok = False
    if "certifies_zero_unknowns" not in data:
        v("MISSING_CERTIFIES_ZERO_UNKNOWNS_FALSE", "certifies_zero_unknowns",
            "Missing boolean false.")
    elif type(data["certifies_zero_unknowns"]) is not bool:
        v("INVALID_CERTIFIES_ZERO_UNKNOWNS", "certifies_zero_unknowns",
            "Must be strict bool false.")
    elif data["certifies_zero_unknowns"] is True:
        cert_true = True
        v("CERTIFIES_ZERO_UNKNOWNS_TRUE", "certifies_zero_unknowns",
            "true is forbidden.")
    else:
        czu_ok = True

    wwcs_ok, wwcs_wc = False, 0
    if "what_we_cannot_say" not in data:
        v("MISSING_WHAT_WE_CANNOT_SAY", "what_we_cannot_say",
            "Missing 'what_we_cannot_say'.")
    elif isinstance(data["what_we_cannot_say"], str):
        wwcs_ok, wwcs_wc = _is_substantive_caveat(_scan_jstr(
            data["what_we_cannot_say"], "what_we_cannot_say", check_pack=False,
            err_code="") or "")
        if not wwcs_ok:
            v("EMPTY_OR_STUB_CAVEAT", "what_we_cannot_say",
                "what_we_cannot_say is empty/stub.")
    elif isinstance(data["what_we_cannot_say"],
        list) and data["what_we_cannot_say"]:
        parts, all_vis = [], True
        for j, e in enumerate(data["what_we_cannot_say"]):
            ve = _scan_jstr(e, f"what_we_cannot_say[{j}]", check_pack=False,
                err_code="EMPTY_OR_STUB_CAVEAT")
            if ve is None or not _has_visible_text(ve):
                all_vis = False
            else:
                parts.append(ve)
        sub_ok, wwcs_wc = _is_substantive_caveat("\n".join(parts))
        wwcs_ok = sub_ok and all_vis
        if not sub_ok:
            v("EMPTY_OR_STUB_CAVEAT", "what_we_cannot_say",
                "Combined what_we_cannot_say is empty/stub.")
    else:
        v("EMPTY_OR_STUB_CAVEAT", "what_we_cannot_say",
            "Must be non-empty string or list.")

    blocks_spec: list[tuple[str, str, Any]] = []
    exec_c = 1 if data.get("executive_summary") is not None else 0
    if exec_c:
        blocks_spec.append(("executive_summary", "executive_summary",
            data["executive_summary"]))
    else:
        v("MISSING_EXECUTIVE_SUMMARY", "executive_summary",
            "Missing 'executive_summary'.")
    layer_c = 0
    if "layers" in data:
        if not isinstance(data["layers"], list):
            v("INVALID_FIELD_TYPE", "layers", "'layers' must be a list.")
        else:
            blocks_spec.extend(("layer_summary", f"layers[{i}]", lo) for i,
                lo in enumerate(data["layers"])); layer_c = len(data["layers"])
    if layer_c == 0 and not allow_single_layer:
        v("INSUFFICIENT_LAYERS", "layers",
            "Requires >= 1 layer (or --allow-single-layer).")

    breps: list[dict[str, Any]] = []
    for role, bloc, bobj in blocks_spec:
        if not isinstance(bobj, dict):
            v("INVALID_SUMMARY_BLOCK", bloc, "Summary block must be object.")
            continue
        _chk_keys(bobj, _JSON_BLOCK_KEYS, f"{bloc}.")
        if "facts" in bobj and "verified_facts" in bobj:
            v("AMBIGUOUS_FIELD_ALIAS", bloc,
                "Use 'facts' or 'verified_facts', not both.")
        if "candidate_universals" in bobj and "universals" in bobj:
            v("AMBIGUOUS_FIELD_ALIAS", bloc,
                "Use 'candidate_universals' or 'universals', not both.")
        btitle = bobj["title"].strip() if isinstance(bobj.get("title"),
            str) and bobj["title"].strip() else bloc
        if "title" in bobj:
            _scan_jstr(bobj["title"], f"{bloc}.title", single_line=True,
                counts_b=False)
        _add_links(bobj.get("backing_links"), f"{bloc}.backing_links")

        def _str_list(fn: str, val: Any) -> int:
            """Handle str list."""
            if val is None:
                return 0
            if not isinstance(val, list):
                v("INVALID_FIELD_TYPE", f"{bloc}.{fn}",
                    f"'{fn}' must be list.")
                return 0
            cnt = 0
            for j, item in enumerate(val):
                if not isinstance(item, str):
                    v("INVALID_SUMMARY_ITEM", f"{bloc}.{fn}[{j}]",
                        "Item must be string.")
                else:
                    _scan_jstr(item, f"{bloc}.{fn}[{j}]")
                    cnt += 1
            return cnt

        fk = (
            "verified_facts" if "verified_facts" in bobj and "facts"
            not in bobj else "facts"
        )
        uk = (
            "universals" if "universals" in bobj and "candidate_universals"
            not in bobj else "candidate_universals"
        )
        cc, fc, uc = _str_list("categories",
            bobj.get("categories")), _str_list(fk, bobj.get(fk)), 0
        if (raw_u := bobj.get(uk)) is not None:
            if not isinstance(raw_u, list):
                v("INVALID_FIELD_TYPE", f"{bloc}.{uk}",
                    f"'{uk}' must be list.")
            else:
                for j, u in enumerate(raw_u):
                    uloc = f"{bloc}.{uk}[{j}]"
                    if isinstance(u, str):
                        _scan_jstr(u, uloc)
                        uc += 1
                    elif isinstance(u, dict):
                        _chk_keys(u, _JSON_UNIV_KEYS, f"{uloc}.")
                        if not isinstance(u.get("claim"), str):
                            v("MISSING_REQUIRED_FIELD", f"{uloc}.claim",
                                "Universal object requires 'claim'.")
                        else:
                            _scan_jstr(u["claim"], f"{uloc}.claim")
                        for uf in ("kill_condition", "binary_kill_condition",
                            "falsifier", "scope"):
                            if uf in u:
                                _scan_jstr(u[uf], f"{uloc}.{uf}")
                        _add_links(u.get("backing_links"),
                            f"{uloc}.backing_links")
                        uc += 1
                    else:
                        v("INVALID_SUMMARY_ITEM", uloc,
                            "Universal must be string or object.")
        breps.append(_eval_caps(role, btitle, cc, fc, uc, budget, viols))

    lsum = _verify_all_links(collected_links,
        base_dir=(self_path.parent if self_path else root_res),
        root_res=root_res, self_res=self_path, verify_anchors=False,
        viols=viols, target_loc=target_label)
    cav = {"what_we_cannot_say_present": wwcs_ok,
        "what_we_cannot_say_word_count": wwcs_wc,
        "certifies_zero_unknowns_false_present": czu_ok,
        "certifies_zero_unknowns_true_detected": cert_true}
    return _build_review_report("check-json", target_label, *fkw, breps,
        exec_c, layer_c, lsum, cav, viols, advs)

def check_json_review(
    path: str | Path, *, max_facts: int, max_categories: int,
    max_universals: int,
    allow_single_layer: bool = False, corpus_root: str | Path | None = None,
    reject_packed_items: bool = False,
    max_semicolons_per_item: int | None = None,
) -> dict[str, Any]:
    """Check JSON review and return validation results."""
    budget = _validate_review_args(max_facts, max_categories, max_universals,
        allow_single_layer, reject_packed_items, max_semicolons_per_item)
    fkw = (budget, allow_single_layer, reject_packed_items,
        max_semicolons_per_item)
    jpath, raw_text, root_res, self_res, pre_v, fatal = _open_review_target(
        path, corpus_root
    )
    if fatal or jpath is None or raw_text is None or root_res is None:
        return _fail_review("check-json", str(path), *fkw, pre_v)
    try:
        data = _parse_json_strict(raw_text)
    except (ValueError, json.JSONDecodeError, RecursionError) as exc:
        return _fail_review("check-json", str(self_res or jpath), *fkw,
            pre_v
            + [
                Violation("INVALID_JSON", str(jpath),
                f"Invalid/unsafe JSON: {exc}")])
    return check_json_data(data, corpus_root=root_res, max_facts=max_facts,
        max_categories=max_categories, max_universals=max_universals,
        allow_single_layer=allow_single_layer,
        reject_packed_items=reject_packed_items,
        max_semicolons_per_item=max_semicolons_per_item,
        target_label=str(self_res or jpath), self_path=self_res,
        pre_violations=pre_v)

# --- GFM Table Detection & `check_repo_tiers` ---

def _split_gfm_cells(line: str, *, cmark_mode: bool = False) -> list[str]:
    """Handle split GFM cells."""
    s = line.strip(" ")
    if not s:
        return []
    pipes, bs = [], 0
    for i, ch in enumerate(s):
        if ch == "\\":
            bs += 1
        else:
            if ch == "|" and (bs == 0 if cmark_mode else bs % 2 == 0):
                pipes.append(i)
            bs = 0
    if not pipes:
        return [s]
    lo = 1 if pipes[0] == 0 else 0
    hi = len(s) - 1 if (pipes[-1] == len(s) - 1
        and (len(pipes) > 1 or lo == 0)) else len(s)
    out, prev = [], lo
    for p in pipes:
        if lo <= p < hi:
            out.append(s[prev:p])
            prev = p + 1
    out.append(s[prev:hi])
    return out

def _detect_gfm_tables(non_code: Sequence[ScannedLine]) -> list[tuple[int, int,
    int]]:
    """Handle detect GFM tables."""
    tables, n, i = [], len(non_code), 0
    while i + 1 < n:
        hdr, dlm = non_code[i], non_code[i + 1]
        if (
            dlm.line_no != hdr.line_no + 1 or not hdr.raw.strip(" ") or
            not dlm.raw.strip(" ")
        ):
            i += 1
            continue
        hr, dr = re.sub(r"^(?: {0,3}> ?)+", "",
            hdr.raw), re.sub(r"^(?: {0,3}> ?)+", "", dlm.raw)
        cands = [(hr, dr)]
        if (m_lm := re.match(r"^ {0,3}(?:[-*+]|[0-9]{1,9}[.)]) +", hr)):
            cands.append((hr[m_lm.end():], dr))
        matched_cols = 0
        for h_c, d_c in cands:
            if ("|" not in d_c and "|" not in h_c) or "-" not in d_c:
                continue
            dc = _split_gfm_cells(d_c)
            if dc and all(_GFM_DELIM_RE.match(c) for c
                in dc) and len(dc) in (len(
                    _split_gfm_cells(h_c, cmark_mode=False)),
                    len(_split_gfm_cells(h_c, cmark_mode=True))):
                matched_cols = len(dc)
                break
        if not matched_cols:
            i += 1
            continue
        rows, j, prev_ln = 0, i + 2, dlm.line_no
        while j < n and non_code[j].line_no == prev_ln + 1 \
            and non_code[j].raw.strip(" ") \
                and not _ATX_HEADING_RE.match(non_code[
            j].raw) and not _THEMATIC_BREAK_RE.match(non_code[j].raw):
            rows, prev_ln, j = rows + 1, non_code[j].line_no, j + 1
        tables.append((hdr.line_no, rows, matched_cols))
        i = j
    return tables

def _iter_code_tokens(tokens: Sequence[InlineToken]) -> list[str]:
    """Handle iter code tokens."""
    out: list[str] = []
    for tok in tokens:
        if tok.kind == "CODE":
            out.append(tok.text)
        elif tok.kind == "LINK" and tok.children:
            out.extend(_iter_code_tokens(tok.children))
    return out


def _line_has_verified_bib_magical_title(text: str) -> bool:
    """Handle line has verified bib magical title."""
    norm = " ".join(_strip_emphasis(text.replace("`", "")).lower().split())
    return any(title in norm for title in _VERIFIED_BIB_MAGICAL_TITLES)


def _mask_verified_bib_magical_titles(text: str) -> str:
    """Handle mask verified bib magical titles."""
    out = text
    for title in _VERIFIED_BIB_MAGICAL_TITLES:
        out = re.sub(re.escape(title), " ", out, flags=re.I)
    return out


def _is_neutral_code_token(tok: str) -> bool:
    """True only for neutral technical identifiers (sota/magic
    slugs/flags/paths), NEVER non-neutral hype words.
    """
    if not tok or "!" in tok:
        return False
    if "://" in tok:
        return True
    if (
        _CODE_NEUTRAL_FLAG_RE.fullmatch(tok)
        or _CODE_NEUTRAL_SLUG_RE.fullmatch(tok)
    ):
        return not any(lbl not in _CODE_NEUTRAL_HYPE_LABELS
            and pat.search(tok) for lbl, pat in _HYPE_PATTERNS)
    if ("/" in tok or "\\" in tok) and re.fullmatch(r"[A-Za-z0-9_./\\-]+",
        tok):
        if tok.startswith(("./", "../",
            "/")) or _CODE_FILE_EXT_RE.search(tok) or "_" in tok:
            return not any(lbl not in _CODE_NEUTRAL_HYPE_LABELS
                and pat.search(tok) for lbl, pat in _HYPE_PATTERNS)
    if _CODE_FILE_EXT_RE.search(tok) and re.fullmatch(r"[A-Za-z0-9_.-]+", tok):
        return not any(lbl not in _CODE_NEUTRAL_HYPE_LABELS
            and pat.search(tok) for lbl, pat in _HYPE_PATTERNS)
    return False


def _code_span_prose_for_hype(code_text: str) -> str:
    """Handle code span prose for hype."""
    stripped = code_text.strip()
    if not stripped or _CODE_CONFIG_ASSIGN_RE.match(stripped):
        return ""
    kept: list[str] = []
    for raw_tok in stripped.split():
        tok = raw_tok.strip("[](){}'\",;:")
        if not tok:
            continue
        if _is_neutral_code_token(tok):
            continue
        kept.append(raw_tok)
    return " ".join(kept)


def _strip_code_operator_exclamations(code_text: str) -> str:
    """Strip code operator exclamations."""
    stripped = code_text.strip()
    if not stripped:
        return ""
    cleaned = _CODE_SHEBANG_RE.sub("", stripped)
    cleaned = _CODE_REGEX_LOOK_RE.sub("(", cleaned)
    cleaned = cleaned.replace("!==", " ").replace("!=", " ")
    cleaned = _CODE_MACRO_RE.sub(lambda m: m.group(0)[:-1], cleaned)
    cleaned = _CODE_FACTORIAL_RE.sub(lambda m: m.group(0)[:-1], cleaned)
    cleaned = _CODE_PREFIX_BANG_RE.sub("", cleaned)
    return cleaned


def _count_code_exclamations(code_text: str) -> tuple[int, bool]:
    """Handle count code exclamations."""
    stripped = code_text.strip()
    if not stripped or stripped == "!":
        return 0, False
    cleaned = _strip_code_operator_exclamations(code_text)
    return cleaned.count("!"), ("!!" in cleaned)


def _unified_tokens_for_hype(tokens: Sequence[InlineToken]) -> tuple[str, int]:
    """Boundary-preserving line reconstruction joining non-exempt inline code
    directly to adjacent text.
    """
    parts: list[str] = []
    bare_bang_count = 0
    for idx, tok in enumerate(tokens):
        if tok.kind == "TEXT":
            parts.append(tok.text)
        elif tok.kind == "LINK":
            if tok.children:
                sub, sb = _unified_tokens_for_hype(tok.children)
                parts.append(sub)
                bare_bang_count += sb
            else:
                parts.append(tok.text)
        elif tok.kind == "CODE":
            c = tok.text
            stripped = c.strip()
            if not stripped:
                parts.append(" ")
            elif stripped == "!":
                prev_ch = parts[-1][-1:] if parts and parts[-1] else ""
                nxt = tokens[idx + 1] if idx + 1 < len(tokens) else None
                nxt_ch = nxt.text[:1] if (nxt is not None and nxt.text) else ""
                if (prev_ch and not prev_ch.isspace()) or (nxt_ch and
                    not nxt_ch.isspace()):
                    parts.append("!")
                else:
                    bare_bang_count += 1
                    parts.append(" ")
            elif _CODE_CONFIG_ASSIGN_RE.match(stripped):
                parts.append(" ")
            else:
                cprose = _code_span_prose_for_hype(c)
                if not cprose:
                    parts.append(" ")
                else:
                    # Keep non-exempt code text directly attached to catch
                    # `revolu`tionary, `game`-changing, `100x` faster, etc.,
                    # while scrubbing legitimate operator exclamations (!=, !a,
                    # O(n!), println!(), (?!...)) inside the code span.
                    parts.append(_strip_code_operator_exclamations(cprose))
        # AUTOLINK and IMAGE emit empty string (consistent with image-splice
        # hype detection)
    return "".join(parts), bare_bang_count


def _scan_prose_hype(scan: CleanDocScan) -> tuple[list[str], list[str], int,
    bool]:
    """Scan prose AND boundary-preserving inline code spans for hype words,
    emojis, and non-operator exclamations.
    """
    para_plain: list[str] = []
    para_unified: list[str] = []
    prev_ln, in_p = -10, False
    code_emoji_hits: set[str] = set()
    bare_bangs_total = 0
    for sl in scan.non_code_lines:
        if not sl.raw.strip(" "):
            para_plain.append("\n")
            para_unified.append("\n")
            in_p = False
            prev_ln = sl.line_no
            continue
        for code_txt in _iter_code_tokens(sl.tokens):
            for e in _HYPE_EMOJIS:
                if e in code_txt:
                    code_emoji_hits.add(e)
        u_raw, u_bare = _unified_tokens_for_hype(sl.tokens)
        bare_bangs_total += u_bare
        h = _extract_heading(sl)
        if h is not None:
            hp = " ".join(_tokens_text(sl.tokens, include_code=False,
                code_as_space=True).split())
            hu = " ".join(u_raw.split())
            para_plain.append("\n" + hp + "\n")
            para_unified.append("\n" + hu + "\n")
            in_p = False
        else:
            lp = " ".join(re.sub(r"^(?: *>)+ *", "",
                _tokens_text(sl.tokens, include_code=False,
                code_as_space=True)).split())
            lu = " ".join(re.sub(r"^(?: *>)+ *", "", u_raw).split())
            # Mask ONLY the exact Cowan (2001) / Miller (1956) title substring
            # so any second `magical` or
            # piggybacked hype word on the same line still triggers
            # HYPE_LANGUAGE_DETECTED.
            lp_masked = _mask_verified_bib_magical_titles(lp)
            lu_masked = _mask_verified_bib_magical_titles(lu)
            sep = " " if (in_p and sl.line_no == prev_ln + 1) else "\n"
            para_plain.append(sep + lp_masked)
            para_unified.append(sep + lu_masked)
            in_p = True
        prev_ln = sl.line_no
    prose_plain = re.sub(r" +", " ", _strip_emphasis("".join(para_plain)))
    prose_unified = re.sub(r" +", " ", _strip_emphasis("".join(para_unified)))
    plain_no_ne = prose_plain.replace("!=", "")
    unified_no_ne = prose_unified.replace("!=", "")
    hype_f = [lbl for lbl,
        pat in _HYPE_PATTERNS if pat.search(prose_plain)
        or pat.search(prose_unified)]
    emojis = [e for e in _HYPE_EMOJIS if e in prose_plain or e
        in prose_unified or e in code_emoji_hits]
    # Repeated bare `!` tokens (>= 2 across prose) count toward exclamation
    # hype; 1 isolated operator `!` does not.
    extra_bare = bare_bangs_total if bare_bangs_total >= 2 else 0
    excl = max(plain_no_ne.count("!"), unified_no_ne.count("!")) + extra_bare
    has_double = ("!!" in plain_no_ne) or ("!!" in unified_no_ne)
    return hype_f, emojis, excl, has_double


def check_repo_tiers(repo_root: str | Path, *, max_front_words: int,
    require_caveat: bool = False) -> dict[str, Any]:
    """Check repo tiers and return validation results."""
    validate_positive_int("max_front_words", max_front_words)
    if not isinstance(require_caveat, bool):
        raise BudgetValidationError("require_caveat must be a bool.")
    viols: list[Violation] = []
    v = lambda c, l, m: viols.append(Violation(c, l, m))
    root_res, root_err = _resolve_root(repo_root, default_root=None)
    if root_err or root_res is None:
        return _build_tier_report(str(repo_root), max_front_words,
            require_caveat, {}, {}, [root_err] if root_err else [])

    tier_paths, tier_scans, tier_info, inodes, digests = {}, {}, {}, {}, {}
    for fname in ("README.md", "CENTAUR.md", "AGENT.md"):
        cand = root_res / fname
        try:
            os.lstat(cand)
        except FileNotFoundError:
            v("MISSING_TIER_FILE", fname, f"Missing '{fname}'.")
            continue
        except (OSError, ValueError) as exc:
            v(_eloop(exc, "TARGET_READ_ERROR"), fname, str(exc))
            continue
        res_f, cont_err = _check_containment(cand, root_res, location=fname)
        if cont_err or res_f is None:
            if cont_err:
                viols.append(cont_err)
            continue
        txt, st, rerr = _read_utf8_text_with_stat(cand, label=fname,
            base_dir=root_res, raw_rel=fname, root_res=root_res)
        if rerr or txt is None or st is None:
            if rerr:
                viols.append(rerr)
            continue
        if (st.st_dev, st.st_ino) in inodes:
            v("DUPLICATE_TIER_FILES", fname,
                f"Shares inode with '{inodes[(st.st_dev, st.st_ino)]}'.")
        else:
            inodes[(st.st_dev, st.st_ino)] = fname
        dig = hashlib.sha256("\n".join(l.rstrip(" ") for l
            in txt.replace("\r\n", "\n").replace("\r",
            "\n").split("\n")).strip().encode("utf-8")).hexdigest()
        if dig in digests:
            v("DUPLICATE_TIER_FILES", fname,
                f"Duplicates content of '{digests[dig]}'.")
        else:
            digests[dig] = fname
        scan_txt = txt
        if fname == "README.md":
            scan_txt = "\n".join(
                "" if ln in _AXIOM0_MARKER_LINES else ln
                for ln
                in txt.replace("\r\n", "\n").replace("\r", "\n").split("\n")
            )
        sc = _scan_clean_markdown(scan_txt, location_prefix=fname)
        viols.extend(sc.violations)
        words_n = len(_canonical_words(
            " ".join(
                [_tokens_text(sl.tokens, include_code=True) for sl
                in sc.non_code_lines]
                + [ln for cb in sc.code_blocks for ln in cb.lines])))
        if words_n == 0:
            v("EMPTY_TIER_FILE", fname, f"'{fname}' has no visible text.")
        tier_paths[fname], tier_scans[fname] = res_f, sc
        tier_info[fname] = {"exists": True, "word_count": words_n,
            "line_count": len(sc.lines),
            "sha256": hashlib.sha256(txt.encode("utf-8")).hexdigest()}

    front_metrics, anchor_cache = {}, {}
    if "README.md" in tier_scans:
        rscan, rtext = (
            tier_scans["README.md"], tier_scans["README.md"].normalized_text
        )
        has_h1 = False
        for sl in rscan.non_code_lines:
            if (h := _extract_heading(sl)) is not None:
                has_h1 = has_h1 or (h[0] == 1 and _has_visible_text(h[1]))
                if _FRONT_MACHINE_HEADING_RE.match(h[
                    1]) or _FRONT_MACHINE_HEADING_RE.match(h[2]):
                    v("TIER_SEPARATION_VIOLATION", f"README.md:{sl.line_no}",
                        f"Heading '{h[1] or h[2]}' belongs in AGENT.md.")
        if not has_h1:
            v("MISSING_FRONT_TITLE", "README.md",
                "README.md requires a visible H1 '# Title'.")
        wc = tier_info["README.md"]["word_count"]
        if wc > max_front_words:
            v("FRONT_WORD_CEILING_EXCEEDED", "README.md",
                f"Word count {wc} > {max_front_words}.")
        links_c = links_a = False
        badges = 0
        for lnk in rscan.links:
            u_t = html.unescape(lnk.raw_target)
            badges += int(bool(_BADGE_URL_RE.search(lnk.raw_target)
                or _BADGE_URL_RE.search(unquote(lnk.raw_target))
                or _BADGE_URL_RE.search(u_t)
                or _BADGE_URL_RE.search(unquote(u_t))))
            kind, tp, lerr = _verify_link(lnk.raw_target,
                location=f"README.md:{lnk.line_no}", base_dir=root_res,
                root_res=root_res, self_res=tier_paths["README.md"],
                verify_anchors=False, cache=anchor_cache)
            if lerr:
                viols.append(lerr)
            elif kind == "relative" and tp and lnk.counts_as_backing:
                links_c = links_c or (tp == tier_paths.get("CENTAUR.md"))
                links_a = links_a or (tp == tier_paths.get("AGENT.md"))
        for req_t, ok in (("CENTAUR.md", links_c), ("AGENT.md", links_a)):
            if req_t in tier_paths and not ok:
                v("MISSING_TIER_LINK", "README.md",
                    f"Missing visible link to {req_t}.")
        hashes, tkv, isos = (
            _FULL_SHA256_RE.findall(rtext), _TELEMETRY_KV_RE.findall(rtext),
            _ISO_TS_RE.findall(rtext)
        )
        logs = sum(1 for ln in rscan.lines if _LOG_LINE_RE.match(ln))
        for cond, msg in ((badges >= 4, f"Badge wall ({badges})."),
            (len(hashes) >= 3, f"{len(hashes)} SHA-256 digests."),
            (len(tkv) >= 6, f"Telemetry kv wall ({len(tkv)})."),
            (logs >= 5, f"Log wall ({logs})."),
            (len(isos) >= 5, f"Timestamp wall ({len(isos)}).")):
            if cond:
                v("TELEMETRY_WALL_DETECTED", "README.md", msg)
        max_cb = 0
        for cb in rscan.code_blocks:
            blen, fne = len(cb.lines), next((ln.strip(" ") for ln in cb.lines
                if ln.strip(" ")), "")
            max_cb = max(max_cb, blen)
            if ((cb.lang in {"json", "jsonl", "ndjson"}
                or (cb.lang == "" and fne[:1] in "{[")) and blen
                >= 15) or blen >= 25:
                v("TELEMETRY_WALL_DETECTED", f"README.md:{cb.start_line}",
                    f"Oversized code/JSON block ({blen} lines).")
        max_tr = max_tc = 0
        for t_ln, t_r, t_c in _detect_gfm_tables(rscan.non_code_lines):
            max_tr, max_tc = max(max_tr, t_r), max(max_tc, t_c)
            if t_r >= 15 or t_c >= 9:
                v("TELEMETRY_WALL_DETECTED", f"README.md:{t_ln}",
                    f"Oversized table ({t_r} rows, {t_c} cols).")
        hype_f, emojis, excl, has_double_excl = _scan_prose_hype(rscan)
        for cond, msg in ((bool(hype_f), f"Hype terms: {', '.join(hype_f)}."),
            (bool(emojis), f"Hype emojis: {' '.join(emojis)}."),
            (has_double_excl or excl >= 3, f"Exclamation hype ({excl}).")):
            if cond:
                v("HYPE_LANGUAGE_DETECTED", "README.md", msg)
        if _has_czu_true(rtext, rscan):
            v("CERTIFIES_ZERO_UNKNOWNS_TRUE", "README.md",
                "README.md asserts 'certifies_zero_unknowns: true'.")
        front_metrics = {"badge_count": badges,
            "full_sha256_count": len(hashes), "max_code_block_lines": max_cb,
            "telemetry_kv_count": len(tkv), "log_line_count": logs,
            "iso_timestamp_count": len(isos), "max_table_rows": max_tr,
            "max_table_cols": max_tc, "hype_matches": hype_f,
            "hype_emojis": emojis, "exclamation_count": excl, "word_count": wc,
            "max_front_words": max_front_words, "links_to_centaur": links_c,
            "links_to_agent": links_a}
        if require_caveat:
            c_info, c_viols = _extract_md_caveat(rscan, set())
            front_metrics["caveat"] = c_info
            viols.extend(cv for cv in c_viols if cv.code
                != "CERTIFIES_ZERO_UNKNOWNS_TRUE")

    for behind in ("CENTAUR.md", "AGENT.md"):
        if behind in tier_scans:
            for lnk in tier_scans[behind].links:
                if (lerr := _verify_link(lnk.raw_target,
                    location=f"{behind}:{lnk.line_no}", base_dir=root_res,
                    root_res=root_res, self_res=tier_paths[behind],
                    verify_anchors=False, cache=anchor_cache)[2]):
                    viols.append(lerr)
    return _build_tier_report(str(root_res), max_front_words, require_caveat,
        tier_info, front_metrics, viols)

# --- Report Builders & Fail-Closed CLI ---

def _fail_review(cmd: str, target: str, budget: ReviewBudget, allow_s: bool,
    rej_p: bool, max_s: int | None, viols: list[Violation]) -> dict[str, Any]:
    """Handle fail review."""
    return _build_review_report(cmd, target, budget, allow_s, rej_p, max_s, [],
        0, 0,
        {"relative_checked": 0, "distinct_backing_files": [],
        "external_skipped": 0, "self_links": 0},
        {"what_we_cannot_say_present": False,
        "what_we_cannot_say_word_count": 0,
        "certifies_zero_unknowns_false_present": False,
        "certifies_zero_unknowns_true_detected": False}, viols, [])

def _build_review_report(cmd: str, target: str, budget: ReviewBudget,
    allow_s: bool, rej_p: bool, max_s: int | None,
    blocks: list[dict[str, Any]], exec_c: int, layer_c: int,
    lsum: dict[str, Any], cav: dict[str, Any], viols: list[Violation],
    advs: list[Advisory]) -> dict[str, Any]:
    """Build review report."""
    passed = not viols
    return {"schema": REPORT_SCHEMA, "command": cmd,
        "verdict": "PASS" if passed else "FAIL", "passed": passed,
        "exit_code": EXIT_PASS if passed else EXIT_FAIL_CLOSED,
        "target": target,
        "budget": {**budget.to_dict(), "allow_single_layer": allow_s,
        "reject_packed_items": rej_p, "max_semicolons_per_item": max_s},
        "summary": {"executive_summary_count": exec_c,
        "layer_summary_count": layer_c, "total_blocks": len(blocks),
        "relative_links_checked": lsum["relative_checked"],
        "distinct_backing_files": len(lsum["distinct_backing_files"]),
        "what_we_cannot_say_present": cav["what_we_cannot_say_present"],
        "certifies_zero_unknowns_false_present": cav[
            "certifies_zero_unknowns_false_present"]}, "blocks": blocks,
            "links": lsum, "caveat": cav,
            "violations": [v.to_dict() for v in viols],
            "advisories": [a.to_dict() for a in advs],
            "certifies_zero_unknowns": False}

def _build_tier_report(repo_root: str, max_fw: int, req_cav: bool,
    tiers: dict[str, Any], fm: dict[str, Any],
    viols: list[Violation]) -> dict[str, Any]:
    """Build tier report."""
    passed = not viols
    return {"schema": REPORT_SCHEMA, "command": "check-repo-tiers",
        "verdict": "PASS" if passed else "FAIL", "passed": passed,
        "exit_code": EXIT_PASS if passed else EXIT_FAIL_CLOSED,
        "target": repo_root,
        "budget": {"max_front_words": max_fw, "require_caveat": req_cav},
        "tiers": tiers, "front_metrics": fm,
        "violations": [v.to_dict() for v in viols],
        "certifies_zero_unknowns": False}

def _cli_err(cmd: str | None, code: str, msg: str) -> dict[str, Any]:
    """Handle CLI err."""
    return {"schema": REPORT_SCHEMA, "command": cmd or "cli",
        "verdict": "FAIL", "passed": False, "exit_code": EXIT_FAIL_CLOSED,
        "violations": [{"code": code, "location": "cli", "message": msg}],
        "certifies_zero_unknowns": False}

class _CliParseError(Exception):
    """Exception raised for CLI parse error conditions."""
class _FailClosedParser(argparse.ArgumentParser):
    """Represent fail closed parser state and behavior."""
    def error(self, message: str) -> NoReturn:
        """Fail closed by raising a parser error on invalid CLI input."""
        raise _CliParseError(message)

def _build_parser() -> _FailClosedParser:
    """Build parser."""
    p = _FailClosedParser(prog="frm_review_budget.py",
        description="Clean-Sheet LangSec Attention-Budget Guard.")
    sub = p.add_subparsers(dest="command")
    for cmd in ("check-markdown", "check-json"):
        sp = sub.add_parser(cmd)
        sp.add_argument("target")
        for fl in ("--max-facts", "--max-categories", "--max-universals",
            "--corpus-root", "--max-semicolons-per-item"):
            sp.add_argument(fl, default=None)
        for fl, dst, dft in (("--allow-single-layer", "allow_single_layer",
            False), ("--reject-packed-items", "reject_packed_items", False),
            ("--json", "emit_json", True)):
            sp.add_argument(fl, dest=dst, action="store_true", default=dft)
        if cmd == "check-markdown":
            sp.add_argument("--verify-anchors", action="store_true",
                default=False)
    st = sub.add_parser("check-repo-tiers")
    st.add_argument("repo_dir")
    st.add_argument("--max-front-words", default=None)
    st.add_argument("--require-caveat", action="store_true", default=False)
    st.add_argument("--json", dest="emit_json", action="store_true",
        default=True)
    return p

def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI entrypoint and return an exit code."""
    try:
        ns = _build_parser().parse_args(argv)
    except _CliParseError as exc:
        print(json.dumps(_cli_err(None, "CLI_ARGUMENT_ERROR", str(exc)),
            indent=2, allow_nan=False, ensure_ascii=True))
        return EXIT_FAIL_CLOSED
    if not ns.command:
        print(json.dumps(
            _cli_err(None, "MISSING_SUBCOMMAND",
            "Expected check-markdown, check-json, or check-repo-tiers."),
            indent=2, allow_nan=False, ensure_ascii=True))
        return EXIT_FAIL_CLOSED
    try:
        if ns.command in {"check-markdown", "check-json"}:
            mf, mc, mu = parse_cli_int_strict("max-facts",
                ns.max_facts), parse_cli_int_strict("max-categories",
                ns.max_categories), parse_cli_int_strict("max-universals",
                ns.max_universals)
            ms = parse_cli_int_strict("max-semicolons-per-item",
                ns.max_semicolons_per_item,
                min_value
                =0) if ns.max_semicolons_per_item is not None else None
            kw = dict(max_facts=mf, max_categories=mc, max_universals=mu,
                allow_single_layer=ns.allow_single_layer,
                corpus_root=ns.corpus_root,
                reject_packed_items=ns.reject_packed_items,
                max_semicolons_per_item=ms)
            if ns.command == "check-markdown":
                report = check_markdown_review(
                    ns.target, verify_anchors=ns.verify_anchors, **kw
                )
            else:
                report = check_json_review(ns.target, **kw)
        elif ns.command == "check-repo-tiers":
            report = check_repo_tiers(ns.repo_dir,
                max_front_words=parse_cli_int_strict("max-front-words",
                ns.max_front_words), require_caveat=ns.require_caveat)
        else:
            report = _cli_err(ns.command, "UNKNOWN_SUBCOMMAND",
                f"Unknown subcommand: {ns.command}")
    except BudgetValidationError as exc:
        report = _cli_err(ns.command, "BUDGET_PARAMETER_INVALID", str(exc))
    except (UnicodeError, RecursionError, ValueError, OSError,
        TypeError) as exc:
        report = _cli_err(ns.command, "FAIL_CLOSED_RUNTIME_ERROR", str(exc))
    print(json.dumps(report, indent=2, allow_nan=False, ensure_ascii=True))
    return int(report["exit_code"])

if __name__ == "__main__":
    raise SystemExit(main())
