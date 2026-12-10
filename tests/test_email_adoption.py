"""Watch emails name both scores: the 0-100 trust score and the adoption score."""
from __future__ import annotations

import pytest

from src.email import adoption_facts, render_watch_notification


def _render(adoption, kind="drop"):
    return render_watch_notification(kind, "o", "r", 90, 61,
                                     decision={"decision": "review"}, adoption=adoption)


def test_adoption_present_shows_score_word_and_count():
    _, html = _render({"count": 40881, "unit": "stars", "score_0_100": 55})
    assert ">Adoption</div>" in html and ">Trust</div>" in html
    assert "#2dd4bf;font-size:40px;font-weight:800;line-height:1;\">55<span" in html
    # the site's adoptionTierWord: 40-64 is Established
    assert ">Established</div>" in html
    assert ">40.9k stars</div>" in html
    assert "Not measured yet" not in html


def test_adoption_downloads_unit_and_level_word_bands():
    _, html = _render({"count": 838, "unit": "downloads/wk", "score_0_100": 12})
    assert ">838 downloads/wk</div>" in html and ">New</div>" in html
    assert adoption_facts({"count": 1, "score_0_100": 90})["word"] == "Load-bearing"
    assert adoption_facts({"count": 1, "score_0_100": 70})["word"] == "Widely relied"
    assert adoption_facts({"count": 1, "score_0_100": 20})["word"] == "Rising"


@pytest.mark.parametrize("adoption", [
    None, {}, {"count": 0, "unit": "stars", "score_0_100": 0},
    {"count": None, "unit": None, "score_0_100": None}, "junk",
])
def test_adoption_absent_reads_not_measured_never_zero(adoption):
    assert adoption_facts(adoption) is None
    _, html = _render(adoption)
    assert ">Adoption</div>" in html and "Not measured yet" in html
    assert "#2dd4bf;font-size:40px" not in html  # no adoption number drawn


def test_adoption_score_missing_falls_back_to_the_count_scale():
    f = adoption_facts({"count": 40881, "unit": "stars"})
    assert f is not None and f["score"] == 51  # log10(40882)/9*100, the badge's scale


def test_adoption_unit_is_html_escaped():
    for kind in ("drop", "improve", "drift", "skills", "answer", "answer_improve"):
        _, html = _render({"count": 1200, "unit": '<b>"x"</b>', "score_0_100": 30}, kind)
        assert "<b>\"x\"</b>" not in html, kind
        assert "1.2k &lt;b&gt;&quot;x&quot;&lt;/b&gt;" in html, kind


def test_bad_count_types_do_not_break_the_email():
    _, html = _render({"count": "<script>", "unit": "stars", "score_0_100": "x"})
    assert "<script>" not in html and "Not measured yet" in html


def test_score_drop_subject_names_the_trust_score():
    subj, html = _render({"count": 5, "unit": "stars", "score_0_100": 10})
    assert "trust score dropped" in subj
    assert "dropped in trust score" in html


_PILL = "background-color:#13303a;color:#2dd4bf;"


def test_certified_pill_shows_only_when_earned():
    subj, html = render_watch_notification(
        "improve", "o", "r", 80, 98, adoption=None,
        decision={"decision": "safe", "decision_reason": "nothing found", "certified": True})
    assert html.count(_PILL) == 1 and ">Certified</span>" in html
    assert ">Safe to connect&nbsp;<span" in html
    assert subj.endswith("now Safe to connect · Certified")
    # not earned
    _, html = render_watch_notification(
        "improve", "o", "r", 80, 98, decision={"decision": "safe", "certified": False})
    assert _PILL not in html and "Certified" not in html
    # a mark flag beside a non-Safe answer is never shown
    subj, html = render_watch_notification(
        "drop", "o", "r", 90, 61, decision={"decision": "review", "certified": True})
    assert _PILL not in html and "Certified" not in subj


def test_full_report_link_goes_to_the_report():
    _, html = render_watch_notification("drift", "o", "r", 80, 80,
                                        page_url="https://agentavow.com/check/o/r")
    assert ('<a href="https://agentavow.com/check/o/r" style="color:#2dd4bf;'
            'text-decoration:none;">Full report &rarr;</a>') in html


# ── watch_adoption: stored catalog reading first, then the live summary ───────────

class _Res:
    def __init__(self, row):
        self._row = row

    def first(self):
        return self._row


class _DB:
    def __init__(self, row=None, fail=False):
        self.row, self.fail = row, fail

    async def execute(self, _q):
        if self.fail:
            raise RuntimeError("db down")
        return _Res(self.row)


@pytest.mark.asyncio
async def test_watch_adoption_reads_the_stored_row_first(monkeypatch):
    from src.api import public_scan_router, watch_email_router

    async def _live(*_a):  # must not be reached
        raise AssertionError("live lookup used")

    monkeypatch.setattr(public_scan_router, "surface_adoption_summary", _live)
    got = await watch_email_router.watch_adoption(
        _DB((55, 40881, "stars")), "github", "o", "r")
    assert got == {"count": 40881, "unit": "stars", "score_0_100": 55}


@pytest.mark.asyncio
async def test_watch_adoption_falls_back_to_live_and_fails_open(monkeypatch):
    from src.api import public_scan_router, watch_email_router

    async def _live(surface, owner, repo):
        assert (surface, owner, repo) == ("npm", "npm", "pkg")
        return 12, 838, "downloads/wk"

    monkeypatch.setattr(public_scan_router, "surface_adoption_summary", _live)
    got = await watch_email_router.watch_adoption(_DB(fail=True), "npm", "npm", "pkg")
    assert got == {"count": 838, "unit": "downloads/wk", "score_0_100": 12}

    async def _none(*_a):
        return None, None, None

    monkeypatch.setattr(public_scan_router, "surface_adoption_summary", _none)
    assert await watch_email_router.watch_adoption(_DB(), "mcp", "mcp", "https://x") is None

    async def _boom(*_a):
        raise RuntimeError("registry down")

    monkeypatch.setattr(public_scan_router, "surface_adoption_summary", _boom)
    assert await watch_email_router.watch_adoption(_DB(), "github", "o", "r") is None
