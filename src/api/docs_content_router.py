"""Server-rendered documentation pages.

The interactive docs live in the SPA (web/src/rebrand/pages/Docs.tsx, rendered with
react-markdown), but a JS-only render is an empty shell to non-browser fetchers —
crawlers, link unfurlers, and app-store/Directory compliance reviewers. This router
serves the SAME Markdown source as fully-rendered, self-contained HTML so every doc is
readable without executing JavaScript.

The Markdown source is the single source of truth: the very same .md files the SPA
imports (web/src/rebrand/docs/*.md) are bundled into the backend image and rendered
here by a small, dependency-free renderer covering exactly the Markdown subset those
docs use (headings, paragraphs, bold, inline + fenced code, ordered/unordered lists,
blockquotes, horizontal rules, links). No content is duplicated, so nothing can drift.

Nginx routes a direct hit on /docs and /docs/<slug> here; in-app soft navigation still
renders the React page. Keep DOCS below in sync with the DOCS array in Docs.tsx.
"""
from __future__ import annotations

import html
import re
from pathlib import Path

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

from src.api import page_meta

router = APIRouter(prefix="/docpages", tags=["docs"])

# slug -> human title, in the same order as Docs.tsx's DOCS array.
DOCS: list[tuple[str, str]] = [
    ("how-grading-works", "How scoring works"),
    ("gate-on-the-grade", "Gate on the answer"),
    ("check-guide", "Reading your scan score"),
    ("behavioral-sandbox", "Behavioral sandbox"),
    ("run-locally", "Run locally & in CI"),
    ("trust-badges", "Add a trust badge"),
    ("verify-attestations", "Verify an attestation"),
    ("mcp-connector", "MCP connector"),
    ("auto-scan-claude-code", "Auto-scan in Claude Code"),
    ("claude-mcp-add", "claude mcp add: add an MCP server to Claude Code, and check it first"),
    ("codex", "Use AgentAvow in Codex"),
    ("codex-mcp-add", "Codex MCP setup: codex mcp add, config.toml, and checking a server first"),
    ("x402", "How we check x402"),
    ("erc8004-agents", "ERC-8004 agents"),
]
_TITLES = dict(DOCS)
_SLUGS = [s for s, _ in DOCS]

# The .md files: the repo path in dev, the image-bundled copy in prod (see Dockerfile).
_CONTENT_DIRS = [
    Path(__file__).resolve().parents[2] / "web" / "src" / "rebrand" / "docs",
    Path("/app/docpages_content"),
    Path("docpages_content"),
]


def _content_dir() -> Path | None:
    for d in _CONTENT_DIRS:
        if d.is_dir():
            return d
    return None


def _load(slug: str) -> str | None:
    d = _content_dir()
    if d is None:
        return None
    f = d / f"{slug}.md"
    if not f.is_file():
        return None
    return f.read_text(encoding="utf-8")


# --- Markdown → HTML (scoped, dependency-free) --------------------------------

_LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
_BOLD_RE = re.compile(r"\*\*([^*]+)\*\*")
_ITALIC_RE = re.compile(
    r"(?<![*\w])\*(?![\s*])([^*\n]+?)(?<!\s)\*(?![*\w])"
    r"|(?<![\w])_(?![\s_])([^_\n]+?)(?<!\s)_(?!\w)"
)
# ./some-slug.md or ./some-slug.md#anchor  → /docs/some-slug or /docs/some-slug#anchor
_INTRA_RE = re.compile(r"^\./([\w-]+)\.md(#[\w-]+)?$")
_META_DESCRIPTION_MAX = 155
# A doc's description ends on a full sentence when one of at least this length fits.
_MIN_SENTENCE_CUT = 110


def _rewrite_href(href: str) -> str:
    m = _INTRA_RE.match(href.strip())
    if m and m.group(1) in _TITLES:
        return f"/docs/{m.group(1)}{m.group(2) or ''}"
    return href.strip()


def _slugify(text: str) -> str:
    """GitHub-style heading id: lowercase, drop punctuation, each space → '-'.

    Must stay byte-identical to `slugify` in web/src/rebrand/lib/slugify.ts — the SPA
    gives the same headings the same ids, so a `#anchor` resolves in both renderers.
    ASCII-only on purpose (JS `\\w` is ASCII; Python's is not).
    """
    text = re.sub(r"[^a-z0-9 _-]", "", text.lower())
    return text.strip(" ").replace(" ", "-")


def _meta_description(text: str, limit: int = _META_DESCRIPTION_MAX,
                      sentence_floor: int = 0) -> str:
    """Cut at the last word boundary so the whole thing (ellipsis included) fits.

    With ``sentence_floor`` set, end at the last full sentence that fits instead, when
    that keeps at least ``sentence_floor`` characters: a search snippet that stops mid-thought
    on "…" reads worse than one that ends on a period.
    """
    if len(text) <= limit:
        return text
    if sentence_floor:
        ends = [m.end() for m in re.finditer(r"[.!?](?=\s)", text[: limit + 1])]
        if ends and ends[-1] >= sentence_floor:
            return text[: ends[-1]]
    cut = text[: limit - 1].rsplit(" ", 1)[0].rstrip(" ,;:—-")
    return f"{cut}…"


def _italics_html(text: str) -> str:
    """Escape ``text`` and render the *...* / _..._ italics in it."""
    out, last = [], 0
    for m in _ITALIC_RE.finditer(text):
        out.append(html.escape(text[last:m.start()]))
        out.append(f"<em>{html.escape(m.group(1) or m.group(2))}</em>")
        last = m.end()
    out.append(html.escape(text[last:]))
    return "".join(out)


def _inline(text: str) -> str:
    """Render inline markdown for a single already-line-joined string.

    Order matters: pull out inline code spans first (their contents must NOT be
    treated as markdown), then escape, then apply links, bold and italic. Code-span and
    link/bold outputs are stitched back with placeholders so escaping never
    double-encodes generated tags.
    """
    tokens: list[str] = []

    def _stash(html_fragment: str) -> str:
        tokens.append(html_fragment)
        return f"\x00{len(tokens) - 1}\x00"

    # 1. inline code spans `...`
    def _code(m: re.Match[str]) -> str:
        return _stash(f"<code>{html.escape(m.group(1))}</code>")

    text = re.sub(r"`([^`]+)`", _code, text)

    # 2. links [text](href) — escape text, rewrite/escape href
    def _link(m: re.Match[str]) -> str:
        label = html.escape(m.group(1))
        href = html.escape(_rewrite_href(m.group(2)), quote=True)
        return _stash(f'<a href="{href}">{label}</a>')

    text = _LINK_RE.sub(_link, text)

    # 3. bold **...** (italics inside bold still render: **does _not_ do**)
    def _bold(m: re.Match[str]) -> str:
        return _stash(f"<strong>{_italics_html(m.group(1))}</strong>")

    text = _BOLD_RE.sub(_bold, text)

    # 4. italic *...* / _..._ (not inside words, so snake_case and 2*3*4 stay literal)
    def _em(m: re.Match[str]) -> str:
        return _stash(f"<em>{html.escape(m.group(1) or m.group(2))}</em>")

    text = _ITALIC_RE.sub(_em, text)

    # 5. escape whatever plain text remains, then restore stashed fragments
    text = html.escape(text)

    def _restore(m: re.Match[str]) -> str:
        return tokens[int(m.group(1))]

    # Restore iteratively: a stashed fragment (e.g. a link) may itself contain a
    # placeholder (e.g. an inline-code span inside the link text), and re.sub does
    # not re-scan inserted text in a single pass. Loop until stable.
    while "\x00" in text:
        new = re.sub(r"\x00(\d+)\x00", _restore, text)
        if new == text:
            break
        text = new
    return text


_TABLE_DELIM_CELL_RE = re.compile(r":?-+:?")


def _table_cells(line: str) -> list[str]:
    """Split one GFM table row into cells: unescaped pipes divide, `\\|` is a literal pipe."""
    row = line.strip()
    if row.startswith("|"):
        row = row[1:]
    if row.endswith("|") and not row.endswith("\\|"):
        row = row[:-1]
    return [c.replace("\\|", "|").strip() for c in re.split(r"(?<!\\)\|", row)]


def _table_aligns(line: str) -> list[str] | None:
    """Column alignments if `line` is a GFM delimiter row (`|---|:--:|`), else None."""
    if "|" not in line or "-" not in line:
        return None
    cells = _table_cells(line)
    if not cells or not all(_TABLE_DELIM_CELL_RE.fullmatch(c) for c in cells):
        return None
    return [
        "center" if c.startswith(":") and c.endswith(":")
        else "right" if c.endswith(":")
        else "left" if c.startswith(":")
        else ""
        for c in cells
    ]


def _is_table_start(lines: list[str], i: int) -> bool:
    """A header row followed by a delimiter row with the same number of columns."""
    if i + 1 >= len(lines) or "|" not in lines[i]:
        return False
    aligns = _table_aligns(lines[i + 1])
    return aligns is not None and len(aligns) == len(_table_cells(lines[i]))


def _render_body(md: str) -> str:
    """Render the supported Markdown subset to an HTML body string."""
    lines = md.replace("\r\n", "\n").split("\n")
    out: list[str] = []
    i = 0
    n = len(lines)
    list_stack: list[str] = []  # "ul" / "ol" currently open

    def _close_lists() -> None:
        while list_stack:
            out.append(f"</{list_stack.pop()}>")

    while i < n:
        line = lines[i]

        # fenced code block
        if line.lstrip().startswith("```"):
            _close_lists()
            i += 1
            code: list[str] = []
            while i < n and not lines[i].lstrip().startswith("```"):
                code.append(lines[i])
                i += 1
            i += 1  # skip closing fence
            out.append(f"<pre><code>{html.escape(chr(10).join(code))}</code></pre>")
            continue

        stripped = line.strip()

        # blank line ends any open list/paragraph grouping
        if not stripped:
            _close_lists()
            i += 1
            continue

        # horizontal rule
        if re.fullmatch(r"-{3,}|\*{3,}|_{3,}", stripped):
            _close_lists()
            out.append("<hr>")
            i += 1
            continue

        # heading
        h = re.match(r"(#{1,6})\s+(.*)$", stripped)
        if h:
            _close_lists()
            level = min(len(h.group(1)), 6)
            text = h.group(2).strip()
            # h2/h3 get a GitHub-style id so ./doc.md#anchor links land on the heading.
            attr = f' id="{_slugify(text)}"' if level in (2, 3) else ""
            out.append(f"<h{level}{attr}>{_inline(text)}</h{level}>")
            i += 1
            continue

        # blockquote (one level; consecutive > lines join)
        if stripped.startswith(">"):
            _close_lists()
            quote: list[str] = []
            while i < n and lines[i].strip().startswith(">"):
                quote.append(re.sub(r"^\s*>\s?", "", lines[i]))
                i += 1
            out.append(f"<blockquote>{_inline(' '.join(q.strip() for q in quote))}</blockquote>")
            continue

        # table (GFM): header row, delimiter row, then body rows until a non-row line
        if _is_table_start(lines, i):
            _close_lists()
            aligns = _table_aligns(lines[i + 1]) or []

            def _cell(tag: str, col: int, text: str) -> str:
                align = aligns[col] if col < len(aligns) else ""
                attr = f' style="text-align:{align}"' if align else ""
                return f"<{tag}{attr}>{_inline(text)}</{tag}>"

            head = "".join(_cell("th", c, t) for c, t in enumerate(_table_cells(lines[i])))
            i += 2
            rows: list[str] = []
            while i < n and lines[i].strip() and "|" in lines[i]:
                # Short rows are padded and long rows cut to the header's width, as GFM does.
                cells = (_table_cells(lines[i]) + [""] * len(aligns))[: len(aligns)]
                rows.append("<tr>" + "".join(_cell("td", c, t) for c, t in enumerate(cells)) + "</tr>")
                i += 1
            out.append(
                '<div class="table-wrap"><table>'
                f"<thead><tr>{head}</tr></thead><tbody>{''.join(rows)}</tbody>"
                "</table></div>"
            )
            continue

        # unordered list item
        um = re.match(r"[-*]\s+(.*)$", stripped)
        if um:
            if not list_stack or list_stack[-1] != "ul":
                _close_lists()
                list_stack.append("ul")
                out.append("<ul>")
            out.append(f"<li>{_inline(um.group(1).strip())}</li>")
            i += 1
            continue

        # ordered list item
        om = re.match(r"\d+\.\s+(.*)$", stripped)
        if om:
            if not list_stack or list_stack[-1] != "ol":
                _close_lists()
                list_stack.append("ol")
                out.append("<ol>")
            out.append(f"<li>{_inline(om.group(1).strip())}</li>")
            i += 1
            continue

        # paragraph: gather consecutive plain lines
        _close_lists()
        para: list[str] = []
        while i < n:
            s = lines[i].strip()
            if (not s or s.startswith(("#", ">", "```"))
                    or re.match(r"[-*]\s+", s) or re.match(r"\d+\.\s+", s)
                    or re.fullmatch(r"-{3,}|\*{3,}|_{3,}", s)
                    or _is_table_start(lines, i)):
                break
            para.append(s)
            i += 1
        out.append(f"<p>{_inline(' '.join(para))}</p>")

    _close_lists()
    return "\n".join(out)


# --- Page template ------------------------------------------------------------

_STYLE = """
  :root { color-scheme: light dark; --bg:#0b0f17; --fg:#e6edf3; --muted:#9aa7b6; --accent:#5eead4; --line:#1e2733; --surface:#111826; }
  @media (prefers-color-scheme: light) { :root { --bg:#ffffff; --fg:#0b0f17; --muted:#5b6673; --accent:#0d9488; --line:#e5e9ef; --surface:#f5f7fa; } }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--fg); font:16px/1.65 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; }
  .wrap { max-width:760px; margin:0 auto; padding:56px 24px 80px; }
  a { color:var(--accent); }
  h1 { font-size:32px; font-weight:800; letter-spacing:-0.02em; margin:0 0 6px; }
  h2 { font-size:20px; font-weight:700; margin:34px 0 8px; padding-top:22px; border-top:1px solid var(--line); }
  h3 { font-size:17px; font-weight:600; margin:22px 0 4px; }
  .sub { color:var(--muted); font-size:14px; margin:0 0 32px; }
  p { color:var(--muted); margin:12px 0; }
  ul, ol { color:var(--muted); margin:12px 0; padding-left:22px; }
  li { margin:3px 0; }
  strong { color:var(--fg); font-weight:600; }
  code { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12.5px; color:var(--accent); background:var(--surface); padding:1px 6px; border-radius:5px; }
  pre { background:var(--surface); border:1px solid var(--line); border-radius:12px; padding:16px; margin:16px 0; overflow-x:auto; }
  pre code { color:var(--fg); background:none; padding:0; font-size:12.5px; }
  blockquote { border-left:3px solid var(--line); margin:16px 0; padding:2px 0 2px 16px; color:var(--muted); font-size:14px; }
  hr { border:none; border-top:1px solid var(--line); margin:32px 0; }
  .table-wrap { overflow-x:auto; margin:16px 0; }
  table { border-collapse:collapse; width:100%; font-size:14px; }
  th, td { border:1px solid var(--line); padding:8px 12px; text-align:left; vertical-align:top; color:var(--muted); }
  th { color:var(--fg); font-weight:600; background:var(--surface); }
  .index { list-style:none; padding:0; margin:24px 0 0; }
  .index li { margin:0; border-top:1px solid var(--line); }
  .index a { display:block; padding:16px 0; color:var(--fg); text-decoration:none; font-weight:600; }
  .index a:hover { color:var(--accent); }
  .index .blurb { display:block; color:var(--muted); font-weight:400; font-size:14px; margin-top:2px; }
  .top { display:flex; gap:10px; align-items:center; max-width:760px; margin:0 auto; padding:18px 24px 0; font-size:14px; color:var(--muted); }
  .top a { color:var(--fg); text-decoration:none; font-weight:600; }
  .top .check { margin-left:auto; color:var(--accent); }
  em { font-style:italic; }
  .home { display:inline-block; margin-top:36px; color:var(--muted); font-size:14px; }
"""


def _page(title: str, description: str, canonical: str, body: str, head_extra: str = "") -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<meta name="description" content="{html.escape(description, quote=True)}">
<link rel="canonical" href="{html.escape(canonical, quote=True)}">
{head_extra}
<style>{_STYLE}</style>
</head>
<body>
  <header class="top"><a href="https://agentavow.com/">AgentAvow</a><span>·</span><a href="/docs">Docs</a><a class="check" href="https://agentavow.com/check">Check a tool</a></header>
  <main class="wrap">
{body}
    <a class="home" href="https://agentavow.com/">← Back to AgentAvow</a>
  </main>
</body>
</html>"""


def _first_paragraph(md: str) -> str:
    """First real paragraph of a doc, as plain text, for the hub blurb."""
    for block in md.replace("\r\n", "\n").split("\n\n"):
        b = block.strip()
        if not b or b.startswith(("#", ">", "```", "-", "*")):
            continue
        text = " ".join(line.strip() for line in b.split("\n"))
        text = _BOLD_RE.sub(r"\1", text)
        text = re.sub(r"`([^`]+)`", r"\1", text)
        text = _LINK_RE.sub(r"\1", text)
        return text
    return ""


# GET and HEAD: crawlers and site audits send HEAD first, and a 405 read as a broken page.
@router.api_route("", methods=["GET", "HEAD"], include_in_schema=False)
async def docs_hub() -> HTMLResponse:
    """SSR docs index — every doc, readable without JavaScript."""
    items = []
    for slug, title in DOCS:
        md = _load(slug) or ""
        blurb = html.escape(_first_paragraph(md))
        items.append(
            f'<li><a href="/docs/{slug}">{html.escape(title)}'
            f'<span class="blurb">{blurb}</span></a></li>'
        )
    body = (
        "<h1>AgentAvow Documentation</h1>\n"
        '<p class="sub">Guides for checking, verifying, gating, and badging AI-agent tools.</p>\n'
        f'<ul class="index">{"".join(items)}</ul>'
    )
    title = "Docs · AgentAvow"
    description = (
        "AgentAvow documentation — how scoring works, gating on the score, verifying "
        "attestations, trust badges, and running locally."
    )
    url = f"{page_meta.SITE}/docs"
    head = "\n".join([
        page_meta.social_meta(title, description, url, og_type="website"),
        page_meta.json_ld_script(page_meta.graph(
            page_meta.web_page(title, description, url, kind="CollectionPage"),
            page_meta.breadcrumbs([("AgentAvow", f"{page_meta.SITE}/"), ("Docs", url)]),
        )),
    ])
    return HTMLResponse(_page(title, description, url, body, head))


@router.api_route("/{slug}", methods=["GET", "HEAD"], include_in_schema=False)
async def docs_page(slug: str) -> HTMLResponse:
    """SSR a single doc by slug — readable without JavaScript."""
    if slug not in _TITLES:
        # A real 404: the hub is still rendered so the reader can find the right page,
        # but crawlers and link checkers must not index a typo as a 200.
        hub = await docs_hub()
        hub.status_code = 404
        return hub
    md = _load(slug)
    if md is None:
        hub = await docs_hub()
        hub.status_code = 404
        return hub
    title = _TITLES[slug]
    # The page already prints the title as its <h1>; drop the doc's own leading "# ..."
    # so there is exactly one h1.
    md = re.sub(r"\A\s*#\s+[^\n]*\n?", "", md, count=1)
    body = (
        f"<h1>{html.escape(title)}</h1>\n"
        '<p class="sub">AgentAvow Docs · agentavow.com</p>\n'
        f"{_render_body(md)}"
    )
    # Same title as the SPA's SEOHead ("<Doc> · Docs" + " · AgentAvow").
    page_title = f"{title} · Docs · AgentAvow"
    description = _meta_description(_first_paragraph(md), sentence_floor=_MIN_SENTENCE_CUT) or f"AgentAvow documentation — {title}."
    url = f"{page_meta.SITE}/docs/{slug}"
    head = "\n".join([
        page_meta.social_meta(page_title, description, url, og_type="article"),
        page_meta.json_ld_script(page_meta.graph(
            page_meta.tech_article(title, description, url),
            page_meta.breadcrumbs([
                ("AgentAvow", f"{page_meta.SITE}/"),
                ("Docs", f"{page_meta.SITE}/docs"),
                (title, url),
            ]),
        )),
    ])
    return HTMLResponse(_page(page_title, description, url, body, head))
