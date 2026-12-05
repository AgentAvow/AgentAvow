"""The sitemap is an index (web/public/sitemap.xml) over the pages sitemap, which the
build writes from web/sitemap-pages.json with lastmod from git (web/scripts/sitemap.mjs),
and the tool pages sitemap the backend serves. IndexNow (scripts/indexnow_ping.py) works
out the same dates, so it pings the pages whose lastmod moved.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import indexnow_ping as ix  # noqa: E402

NS = "{http://www.sitemaps.org/schemas/sitemap/0.9}"
INDEX = (ROOT / "web/public/sitemap.xml").read_text()
CONFIG = json.loads((ROOT / "web/sitemap-pages.json").read_text())
ROBOTS = (ROOT / "web/public/robots.txt").read_text()


def test_sitemap_xml_is_an_index_of_pages_and_tools() -> None:
    root = ET.fromstring(INDEX)
    assert root.tag == f"{NS}sitemapindex"
    locs = [e.findtext(f"{NS}loc") for e in root.iter(f"{NS}sitemap")]
    assert locs == [
        "https://agentavow.com/sitemap-pages.xml",
        "https://agentavow.com/sitemap-tools.xml",
    ]


def test_robots_txt_sitemap_lines_point_at_real_sitemaps() -> None:
    lines = re.findall(r"^Sitemap:\s*(\S+)$", ROBOTS, re.M)
    assert "https://agentavow.com/sitemap.xml" in lines
    served = {"https://agentavow.com/sitemap.xml", "https://agentavow.com/sitemap-pages.xml",
              "https://agentavow.com/sitemap-tools.xml"}
    assert set(lines) <= served


def test_every_page_has_existing_sources_and_no_duplicates() -> None:
    paths = [p["path"] for p in CONFIG["pages"]]
    assert len(paths) == len(set(paths)) >= 30
    for page in CONFIG["pages"]:
        assert page["path"].startswith("/")
        assert page["sources"], page["path"]
        for src in page["sources"]:
            assert (ROOT / src).is_file(), (page["path"], src)


def test_no_changefreq_or_priority_anywhere() -> None:
    text = INDEX + (ROOT / "web/scripts/sitemap.mjs").read_text()
    assert "changefreq" not in text and "priority" not in text


def test_prerender_writes_the_pages_sitemap() -> None:
    script = (ROOT / "web/scripts/prerender.mjs").read_text()
    assert "import { writePagesSitemap } from './sitemap.mjs'" in script
    assert "writePagesSitemap(DIST)" in script


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True).stdout.strip()


@pytest.mark.skipif(_git("rev-parse", "--is-shallow-repository") != "false",
                    reason="needs full git history")
def test_indexnow_lastmod_is_the_last_commit_on_the_page_sources() -> None:
    urls = ix.page_lastmods()
    assert list(urls) == [CONFIG["site"] + p["path"] for p in CONFIG["pages"]]
    page = next(p for p in CONFIG["pages"] if p["path"] == "/codex")
    assert urls["https://agentavow.com/codex"] == _git(
        "log", "-1", "--first-parent", "--format=%cs", "--", *page["sources"])
    assert all(re.fullmatch(r"\d{4}-\d{2}-\d{2}", d) for d in urls.values())


def test_indexnow_without_git_history_sends_pages_undated(monkeypatch) -> None:
    monkeypatch.setattr(ix, "_git", lambda *a: "true" if a[0] == "rev-parse" else "2020-01-01")
    urls = ix.page_lastmods()
    assert urls and set(urls.values()) == {""}


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node")
def test_build_and_indexnow_agree(tmp_path: Path) -> None:
    """The sitemap the build writes and the dates IndexNow compares are the same."""
    subprocess.run(
        ["node", "--input-type=module", "-e",
         f"import {{ writePagesSitemap }} from {json.dumps(str(ROOT / 'web/scripts/sitemap.mjs'))};"
         f"writePagesSitemap({json.dumps(str(tmp_path))})"],
        check=True, cwd=ROOT,
    )
    built = (tmp_path / "sitemap-pages.xml").read_text()
    assert "changefreq" not in built and "priority" not in built
    assert ix.read_sitemap(built) == ix.page_lastmods()


def test_changed_only_pings_the_page_whose_source_moved(monkeypatch, tmp_path) -> None:
    dates = {"/": "2026-11-10", "/codex": "2026-11-18"}
    pages = tmp_path / "sitemap-pages.json"
    pages.write_text(json.dumps({"site": "https://agentavow.com",
                                 "pages": [{"path": p, "sources": [p]} for p in dates]}))
    monkeypatch.setattr(ix, "PAGES", pages)
    monkeypatch.setattr(
        ix, "_git", lambda *a: "false" if a[0] == "rev-parse" else dates[a[-1]])
    sent: list[list[str]] = []
    monkeypatch.setattr(ix, "post", lambda payload: sent.append(payload["urlList"]) or 200)
    state = ["--changed-only", "--state", str(tmp_path / "state.json")]

    ix.main(state)
    dates["/codex"] = "2026-12-04"  # a commit touched the /codex page source
    ix.main(state)
    ix.main(state)  # nothing moved since
    assert sent == [
        ["https://agentavow.com/", "https://agentavow.com/codex"],
        ["https://agentavow.com/codex"],
    ]
