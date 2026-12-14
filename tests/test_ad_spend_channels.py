"""Ad spend per channel (utm_source), the previous-period total, and the guard that keeps
one channel from overwriting another's spend row."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from src.api.ad_spend_router import channel_of
from tests.test_ad_spend import _auth, _token, client  # noqa: F401 (fixture)

URL = "/api/v1/admin/ad-spend"


def _day(offset: int = 0) -> str:
    return (datetime.now(timezone.utc).date() - timedelta(days=offset)).isoformat()


@pytest.mark.parametrize("raw,channel", [
    ("reddit", "reddit"), ("Reddit", "reddit"), ("twitter", "x"), ("X", "x"),
    ("google", "google"), ("  ", "(no utm_source)"), (None, "(no utm_source)"),
    ("newsletter", "newsletter"),
    # Our marketing bot's links, whole or cut short: one channel.
    ("agentgraph_bot", "agentgraph_bot"), ("agentgraph_bot_bluesky", "agentgraph_bot"),
    ("agentgraph_", "agentgraph_bot"), ("agentgraph_bot…", "agentgraph_bot"),
    ("AgentGraph_Bot...", "agentgraph_bot"), ("  agentgraph_x…  ", "agentgraph_bot"),
    ("agentgraph", "agentgraph"), ("my_agentgraph_bot", "my_agentgraph_bot"),
])
def test_channel_of(raw, channel):
    assert channel_of(raw) == channel


@pytest.mark.asyncio
async def test_bot_sources_are_one_channel_row(client, db):  # noqa: F811
    """utm_source agentgraph_bot / agentgraph_ / agentgraph_bot… (truncated by the
    platforms) show as ONE channel row, labelled for people; events stay as stored."""
    token = await _token(client, db, admin=True)
    for src in ("agentgraph_bot", "agentgraph_", "agentgraph_bot…", "agentgraph_bot_x"):
        await _visit(client, {"utm_source": src, "utm_campaign": "bot"}, copy=src == "agentgraph_")
    out = (await client.get(f"{URL}/cost-per-action", headers=_auth(token),
                            params={"days": 7, "group_by": "source"})).json()
    bot = [r for r in out["rows"] if r["channel"].startswith("agentgraph")]
    assert len(bot) == 1
    assert bot[0]["channel"] == "agentgraph_bot"
    assert bot[0]["label"] == "Our bot posts (agentgraph_bot)"
    assert bot[0]["lp_view"] == 4 and bot[0]["copy_plugin_cmd"] == 1
    assert {r["channel"]: r["label"] for r in out["rows"]}["reddit"] == "Reddit"
    # The funnel by campaign still reports each stored utm_source as it arrived.
    funnel = (await client.get("/api/v1/analytics/attribution/campaigns",
                               headers=_auth(token), params={"days": 7})).json()
    sources = {r["source"] for r in funnel["campaigns"] if r["campaign"] == "bot"}
    assert {"agentgraph_bot", "agentgraph_", "agentgraph_bot…"} <= sources


async def _visit(client, utm: dict, copy: bool = False) -> None:  # noqa: F811
    sid = str(uuid.uuid4())
    await client.post("/api/v1/analytics/event", json={
        "event_type": "lp_view", "session_id": sid, "page": "/claude-code", "metadata": utm})
    if copy:
        await client.post("/api/v1/analytics/event", json={
            "event_type": "cta_click", "session_id": sid, "page": "/claude-code",
            "intent": "copy_plugin_cmd"})


@pytest.mark.asyncio
async def test_cost_by_channel_lists_every_channel(client, db):  # noqa: F811
    token = await _token(client, db, admin=True)
    reddit = {"utm_source": "reddit", "utm_campaign": "2026-11-test-dev", "utm_content": "d1"}
    x = {"utm_source": "twitter", "utm_campaign": "2026-11-test-x", "utm_content": "x1"}
    for i in range(4):
        await _visit(client, reddit, copy=i < 2)
    await _visit(client, x, copy=True)
    await _visit(client, {"utm_source": "newsletter", "utm_campaign": "nl"})
    for campaign, source, spend in (("2026-11-test-dev", "reddit", "8.00"),
                                    ("2026-11-test-x", "x", "5.00")):
        r = await client.put(URL, headers=_auth(token), json={
            "day": _day(), "utm_campaign": campaign, "utm_source": source,
            "spend_usd": spend})
        assert r.status_code == 200, r.text

    out = (await client.get(f"{URL}/cost-per-action", headers=_auth(token),
                            params={"days": 7, "group_by": "source"})).json()
    rows = {r["channel"]: r for r in out["rows"]}
    assert {"reddit", "x", "google", "newsletter"} <= set(rows)
    assert rows["reddit"]["lp_view"] == 4 and rows["reddit"]["copy_plugin_cmd"] == 2
    assert rows["reddit"]["cost_per_lp_view"] == 2.0
    assert rows["reddit"]["cost_per_copy_plugin_cmd"] == 4.0
    assert rows["x"]["lp_view"] == 1 and rows["x"]["cost_per_copy_plugin_cmd"] == 5.0
    assert rows["google"]["spend_usd"] == 0 and rows["google"]["cost_per_lp_view"] is None
    assert rows["newsletter"]["spend_usd"] == 0 and rows["newsletter"]["lp_view"] == 1
    assert out["total"]["spend_usd"] == 13.0
    assert "previous" not in out

    # The default stays per ad, unchanged.
    by_ad = (await client.get(f"{URL}/cost-per-action", headers=_auth(token),
                              params={"days": 7})).json()
    assert {r["utm_content"] for r in by_ad["rows"]} >= {"d1", "x1"}


@pytest.mark.asyncio
async def test_previous_period_total(client, db):  # noqa: F811
    token = await _token(client, db, admin=True)
    for day, spend in ((_day(0), "4.00"), (_day(3), "6.00"), (_day(9), "20.00"),
                       (_day(20), "100.00")):
        await client.put(URL, headers=_auth(token), json={
            "day": day, "utm_campaign": "c", "utm_content": day, "utm_source": "reddit",
            "spend_usd": spend})
    out = (await client.get(f"{URL}/cost-per-action", headers=_auth(token),
                            params={"days": 7, "previous": "true", "campaign": "c"})).json()
    assert out["total"]["spend_usd"] == 10.0
    assert out["previous"]["spend_usd"] == 20.0
    assert out["previous"]["lp_view"] == 0


async def _install_visit(client, utm: dict, intents: tuple[str, ...]) -> None:  # noqa: F811
    sid = str(uuid.uuid4())
    await client.post("/api/v1/analytics/event", json={
        "event_type": "lp_view", "session_id": sid, "page": "/claude-code", "metadata": utm})
    for intent in intents:
        await client.post("/api/v1/analytics/event", json={
            "event_type": "cta_click", "session_id": sid, "page": "/claude-code",
            "intent": intent})


@pytest.mark.asyncio
async def test_cost_per_install_counts_all_three_actions_once_per_visit(client, db):  # noqa: F811
    """An install is any of copy a plugin install command, Add to Claude, Add to
    ChatGPT; a visit that did two counts once. Only visits with an ad utm_medium are ad
    installs: an unpaid post tagged utm_source=reddit is not, nor is a newsletter."""
    token = await _token(client, db, admin=True)
    google = {"utm_source": "google", "utm_medium": "paid-search", "utm_campaign": "g",
              "utm_content": "d1-automatic"}
    reddit = {"utm_source": "reddit", "utm_medium": "paid-social", "utm_campaign": "r",
              "utm_content": "r1"}
    await _install_visit(client, google, ("copy_plugin_cmd",))
    await _install_visit(client, google, ("add_claude",))
    await _install_visit(client, google, ("copy_plugin_cmd", "add_claude"))  # once
    await _install_visit(client, google, ())  # landed only
    await _install_visit(client, reddit, ("add_chatgpt",))
    await _install_visit(client, {"utm_source": "reddit", "utm_campaign": "post"},
                         ("add_claude",))  # an unpaid Reddit post: not an ad install
    await _install_visit(client, {"utm_source": "newsletter", "utm_campaign": "nl"},
                         ("copy_plugin_cmd",))  # unpaid: not an ad install
    for campaign, source, spend in (("g", "google", "30.00"), ("r", "reddit", "20.00")):
        r = await client.put(URL, headers=_auth(token), json={
            "day": _day(), "utm_campaign": campaign, "utm_source": source,
            "spend_usd": spend})
        assert r.status_code == 200, r.text

    out = (await client.get(f"{URL}/cost-per-action", headers=_auth(token),
                            params={"days": 7, "group_by": "source"})).json()
    rows = {r["channel"]: r for r in out["rows"]}
    assert rows["google"]["install"] == 3 and rows["google"]["copy_plugin_cmd"] == 2
    assert rows["google"]["ad_install"] == 3 and rows["google"]["cost_per_install"] == 10.0
    assert rows["reddit"]["install"] == 2 and rows["reddit"]["ad_install"] == 1
    assert rows["reddit"]["cost_per_install"] == 20.0
    assert rows["newsletter"]["install"] == 1 and rows["newsletter"]["cost_per_install"] is None
    assert out["total"]["install"] == 6
    assert out["total"]["ad_install"] == 4
    assert out["total"]["cost_per_install"] == 12.5  # $50 / 4
    # Per ad, the spend rows above have no utm_content; the total still counts the
    # channel's ad installs rather than dropping them.
    by_ad = (await client.get(f"{URL}/cost-per-action", headers=_auth(token),
                              params={"days": 7})).json()
    assert by_ad["total"]["ad_install"] == 4 and by_ad["total"]["cost_per_install"] == 12.5
    # The per-campaign funnel carries the same install count.
    funnel = (await client.get("/api/v1/analytics/attribution/campaigns",
                               headers=_auth(token), params={"days": 7})).json()
    assert sum(r["install"] for r in funnel["campaigns"] if r["campaign"] == "g") == 3


@pytest.mark.asyncio
async def test_cost_view_with_end_uses_whole_utc_days(client, db):  # noqa: F811
    """With ``end`` the window is the ``days`` whole UTC days ending on it, for spend
    and visits alike; ``previous`` is the same number of days just before."""
    token = await _token(client, db, admin=True)
    tags = {"utm_source": "reddit", "utm_medium": "paid-social", "utm_campaign": "w",
            "utm_content": "w1"}
    await _install_visit(client, tags, ("copy_plugin_cmd",))  # today
    for day, spend in ((_day(0), "1.00"), (_day(1), "2.00"), (_day(7), "4.00"),
                       (_day(8), "8.00"), (_day(14), "16.00")):
        await client.put(URL, headers=_auth(token), json={
            "day": day, "utm_campaign": "w", "utm_content": day, "utm_source": "reddit",
            "spend_usd": spend})

    # Ending yesterday: today's spend and today's install are both left out.
    out = (await client.get(f"{URL}/cost-per-action", headers=_auth(token), params={
        "days": 7, "group_by": "source", "previous": "true", "end": _day(1)})).json()
    assert out["start"] == _day(7) and out["end"] == _day(1)
    assert out["total"]["spend_usd"] == 6.0  # days 1 and 7
    assert out["total"]["install"] == 0 and out["total"]["cost_per_install"] is None
    assert out["previous"]["spend_usd"] == 24.0  # days 8 and 14

    # Ending today: today's visit counts.
    out = (await client.get(f"{URL}/cost-per-action", headers=_auth(token), params={
        "days": 7, "group_by": "source", "end": _day(0)})).json()
    assert out["total"]["spend_usd"] == 3.0
    assert out["total"]["ad_install"] == 1 and out["total"]["cost_per_install"] == 3.0

    # A day far in the past or in the future is refused.
    for bad in (_day(-2), _day(500)):
        r = await client.get(f"{URL}/cost-per-action", headers=_auth(token),
                             params={"days": 7, "end": bad})
        assert r.status_code == 422


@pytest.mark.asyncio
async def test_one_channel_cannot_overwrite_another(client, db):  # noqa: F811
    token = await _token(client, db, admin=True)
    body = {"day": _day(), "utm_campaign": "shared", "utm_content": "a",
            "utm_source": "reddit", "spend_usd": "3.00"}
    assert (await client.put(URL, headers=_auth(token), json=body)).status_code == 200
    r = await client.put(URL, headers=_auth(token), json={**body, "utm_source": "google"})
    assert r.status_code == 409 and "reddit" in r.json()["detail"]
    # Same channel (any spelling) still replaces its own row.
    r = await client.put(URL, headers=_auth(token),
                         json={**body, "utm_source": "Reddit", "spend_usd": "5.00"})
    assert r.status_code == 200
    rows = (await client.get(URL, headers=_auth(token))).json()["rows"]
    assert [x["spend_usd"] for x in rows if x["utm_campaign"] == "shared"] == [5.0]

    csv = f"Date,Ad Name,Amount Spent (USD)\n{_day()},a,9.00\n{_day()},b,1.00\n"
    out = (await client.post(f"{URL}/import", headers=_auth(token), json={
        "csv": csv, "utm_campaign": "shared", "utm_source": "x"})).json()
    assert out["imported"] == 1 and any("already has spend from" in e for e in out["errors"])


@pytest.mark.asyncio
async def test_x_and_google_spend_entry_is_admin_only(client, db):  # noqa: F811
    """A read-only viewer reads the channel view but cannot enter spend."""
    from src.models import Entity

    viewer = await _token(client, db, admin=False)
    me = (await client.get("/api/v1/auth/me", headers=_auth(viewer))).json()
    entity = await db.get(Entity, uuid.UUID(me["id"]))
    entity.is_admin_viewer = True
    await db.flush()
    r = await client.get(f"{URL}/cost-per-action", headers=_auth(viewer),
                         params={"days": 7, "group_by": "source", "previous": "true"})
    assert r.status_code == 200 and "previous" in r.json()
    for source in ("x", "google"):
        r = await client.put(URL, headers=_auth(viewer), json={
            "day": _day(), "utm_campaign": f"2026-11-test-{source}", "utm_source": source,
            "spend_usd": "1.00"})
        assert r.status_code == 403
