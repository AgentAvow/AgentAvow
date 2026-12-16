"""scripts/ci/brand_copy_lint.py: banned brand words in user-facing copy (docs/brand v1).

No database, network or app import.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_SPEC = importlib.util.spec_from_file_location(
    "brand_copy_lint", ROOT / "scripts" / "ci" / "brand_copy_lint.py"
)
assert _SPEC and _SPEC.loader
lint = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = lint  # dataclasses look the module up while building Hit
_SPEC.loader.exec_module(lint)


def _rules(path: str, source: str) -> list[tuple[str, str]]:
    return [(h.rule, h.text) for h in lint.scan_text(path, source)]


def test_tsx_flags_copy_not_code():
    src = "\n".join(
        [
            "import { grade } from './gradeSystem'",
            "// we grade it here, in a comment",
            "const x = result.grade",
            "const cls = 'grade-pill text-sm'",
            "export function A() {",
            "  return <p className=\"seamless\">AgentAvow grades every tool.</p>",
            "}",
        ]
    )
    assert _rules("web/src/rebrand/pages/A.tsx", src) == [("grade", "grades")]


def test_tsx_bare_jsx_text_line_and_short_label():
    src = "\n".join(
        [
            "<p>",
            "  Checks are seamless and fast",
            "</p>",
            "<span>Safe</span>",
            "const key = 'safe'",
            "const decision = { safe: 1 }",
        ]
    )
    assert _rules("web/src/rebrand/pages/A.tsx", src) == [
        ("hype", "seamless"),
        ("short-label", "Safe"),
    ]


def test_tsx_arrow_and_template_paths_are_not_copy():
    src = "\n".join(
        [
            "onClick={() => patch(grade === 'certified' ? { grade: '' } : {})}",
            "<Link to={`/browse?surface=${s}&grade=certified`}>{n} tools</Link>",
        ]
    )
    assert _rules("web/src/rebrand/pages/A.tsx", src) == []


def test_markdown_skips_code_urls_and_counts_letter_grade_once():
    src = "\n".join(
        [
            "We never give a letter grade.",
            "Read the `grade` field, or see https://agentavow.com/docs/gate-on-the-grade.",
            "```bash",
            "curl ... | jq .grade  # graded",
            "```",
            "Signatures you can recompute offline, in a rainbow.",
            "Don't connect if it reads red.",
        ]
    )
    assert _rules("docs/quickstart.md", src) == [
        ("letter-grade", "letter grade"),
        ("recompute", "recompute"),
        ("rainbow", "rainbow"),
        ("short-label", "Don't connect"),
    ]


def test_words_inside_other_words_pass():
    assert _rules("docs/x.md", "Upgrade and downgrade; an elevator; gradebook.") == []
    assert _rules("docs/x.md", "A robustly built tool.") == [("hype", "robustly")]


def test_faq_questions_are_never_flagged():
    src = "\n".join(
        [
            "{ q: 'What if a skill changes after I install it?', a: 'We check it again.' },",
            '{ "@type": "Question", "name": "Is your agent safe to connect to this tool?" },',
            "<h3>Is this tool safe to connect?</h3>",
        ]
    )
    assert _rules("web/src/rebrand/pages/FAQ.tsx", src) == []
    assert _rules("docs/x.md", "### What if a skill changes after I install it?") == []


def test_inline_allow_marker():
    src = "Quoting the old page: it graded tools. <!-- brand-lint: allow -->"
    assert _rules("docs/x.md", src) == []


def test_allowlist_entries(tmp_path):
    f = tmp_path / "allow.txt"
    f.write_text(
        "# comment\n"
        "docs/*.md :: grade :: legacy grade field  # the API field\n"
        "web/**/*.tsx :: hype\n",
        encoding="utf-8",
    )
    entries = lint.load_allowlist(f)
    assert entries == [
        ("docs/*.md", "grade", "legacy grade field"),
        ("web/**/*.tsx", "hype", ""),
    ]
    hit = lint.Hit("docs/a.md", 1, "grade", "grade", "the legacy grade field is deprecated")
    assert lint.allowed(hit, entries)
    assert not lint.allowed(lint.Hit("docs/adr/a.md", 1, "grade", "grade", hit.context), entries)
    assert lint.allowed(lint.Hit("web/src/x/A.tsx", 1, "hype", "robust", "robust"), entries)
    assert not lint.allowed(lint.Hit("web/src/x/A.tsx", 1, "grade", "grade", "x y"), entries)


def test_new_hits_ignores_existing_and_moved_lines():
    def hit(line: int, ctx: str) -> object:
        return lint.Hit("docs/a.md", line, "grade", "graded", ctx)

    base = [hit(3, "it graded tools"), hit(9, "also graded")]
    head = [hit(5, "it graded tools"), hit(10, "also graded"), hit(12, "newly graded copy")]
    assert [h.context for h in lint.new_hits(base, head)] == ["newly graded copy"]
    # A second copy of an existing line is new.
    assert len(lint.new_hits(base, [*head, hit(20, "it graded tools")])) == 2


def test_scope_globs():
    assert lint.is_scanned("web/src/rebrand/pages/Home.tsx")
    assert lint.is_scanned("web/src/rebrand/components/trust/X.tsx")
    assert lint.is_scanned("web/src/rebrand/docs/check-guide.md")
    assert lint.is_scanned("docs/quickstart.md")
    assert lint.is_scanned("docs/tutorials/a/b.md")
    assert lint.is_scanned("web/public/llms.txt")
    assert not lint.is_scanned("docs/adr/0001-x.md")
    assert not lint.is_scanned("docs/brand/voice-and-words.md")  # the rules quote the words
    assert not lint.is_scanned("docs/internal/brand/strategy.md")
    assert not lint.is_scanned("web/src/rebrand/pages/AdminDashboard.tsx")
    assert not lint.is_scanned("web/src/components/trust/gradeSystem.ts")


def test_repo_scan_warns_without_failing(capsys):
    assert lint.main(["--quiet"]) == 0
    assert "brand-copy-lint:" in capsys.readouterr().out


def test_missing_base_is_warn_only(capsys):
    assert lint.main(["--quiet", "--base", "refs/heads/no-such-branch-for-brand-lint"]) == 0
    assert "not found; warn only" in capsys.readouterr().out
