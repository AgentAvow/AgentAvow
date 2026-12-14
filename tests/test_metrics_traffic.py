"""GET /admin/metrics/traffic — the durable Claude-origin traffic series the snapshot cron
writes to Redis (hash per UTC day, no TTL). Admin only; missing days are absent, never
fabricated; ints are ints; the notes explain why these differ from the MCP counters."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

import src.api.metrics_dashboard_router as md
from src.api.deps import get_current_entity
from src.api.rate_limit import rate_limit_reads, rate_limit_writes


class _FakeRedis:
    def __init__(self) -> None:
        self.hashes: dict[str, dict[bytes, bytes]] = {}

    async def hgetall(self, key):
        return dict(self.hashes.get(key, {}))


def _day(offset: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=offset)).strftime("%Y-%m-%d")


@pytest.fixture
def redis(monkeypatch):
    fake = _FakeRedis()
    monkeypatch.setattr("src.redis_client.get_redis", lambda: fake)
    return fake


def _app(admin: bool = True) -> FastAPI:
    app = FastAPI()
    app.include_router(md.router, prefix="/api/v1")
    app.dependency_overrides[get_current_entity] = lambda: SimpleNamespace(is_admin=admin)
    app.dependency_overrides[rate_limit_reads] = lambda: None
    app.dependency_overrides[rate_limit_writes] = lambda: None
    return app


def _row(day: str, machines: int, **extra) -> dict[bytes, bytes]:
    base = {"day": day, "cc_machines": machines, "cc_new_machines_30d": 10,
            "claudeai_reqs": 700, "hook_machines_nginx": 9, "calls_claude_code": 4,
            "callers_claude_code": 2, "log_complete": 1, "hook_top_version": "0.1.13"}
    base.update(extra)
    return {k.encode(): str(v).encode() for k, v in base.items()}


async def test_series_is_per_day_with_gaps_left_empty(redis):
    redis.hashes[f"ag:metrics:traffic:{_day(2)}"] = _row(_day(2), 132)
    redis.hashes[f"ag:metrics:traffic:{_day(0)}"] = _row(_day(0), 217, log_complete=0)
    async with AsyncClient(transport=ASGITransport(app=_app()), base_url="http://t") as c:
        res = await c.get("/api/v1/admin/metrics/traffic", params={"days": 3})
    assert res.status_code == 200
    body = res.json()
    assert body["days"] == [_day(2), _day(1), _day(0)]
    # yesterday has no row: absent from rows, None in the series — never invented
    assert [r["day"] for r in body["rows"]] == [_day(2), _day(0)]
    assert body["series"]["cc_machines"] == [132, None, 217]
    assert body["covered_days"] == 2
    assert body["latest"]["cc_machines"] == 217 and body["latest"]["log_complete"] == 0
    # ints decoded as ints, strings kept as strings
    assert body["rows"][0]["calls_claude_code"] == 4
    assert body["rows"][0]["hook_top_version"] == "0.1.13"
    assert any("nginx-origin" in n for n in body["notes"])


@pytest.mark.parametrize("day,source,shown", [
    ("2026-10-19", None, True),            # the protocol-reject proxy, valid through 10-19
    ("2026-10-20", None, False),           # proxy gone after the SDK upgrade: blanked
    ("2026-10-21", "nginx_400", False),
    ("2026-10-25", "session_start", True),  # from the server's session-start counter
])
def test_cc_sessions_series_break(day, source, shown):
    row = {"day": day, "cc_sessions": 1400, "owner_cc_sessions": 3}
    if source:
        row["cc_sessions_source"] = source
    out = md._drop_dead_cc_sessions(dict(row))
    assert (out["cc_sessions"] == 1400) is shown
    assert (out["owner_cc_sessions"] == 3) is shown
    assert any("Series break at 2026-10-20" in n for n in md._TRAFFIC_NOTES)


async def test_non_admin_is_refused(redis):
    async with AsyncClient(transport=ASGITransport(app=_app(admin=False)), base_url="http://t") as c:
        res = await c.get("/api/v1/admin/metrics/traffic")
    assert res.status_code in (401, 403)


async def test_redis_failure_fails_open(monkeypatch):
    class _Down:
        async def hgetall(self, key):
            raise ConnectionError("redis down")

    monkeypatch.setattr("src.redis_client.get_redis", lambda: _Down())
    async with AsyncClient(transport=ASGITransport(app=_app()), base_url="http://t") as c:
        res = await c.get("/api/v1/admin/metrics/traffic", params={"days": 7})
    assert res.status_code == 200
    assert res.json()["rows"] == [] and res.json()["latest"] is None


def _snapshot_module():
    import importlib.util
    from pathlib import Path
    path = (Path(__file__).resolve().parents[1] / "scripts" / "ops"
            / "anthropic_traffic_snapshot.py")
    spec = importlib.util.spec_from_file_location("anthropic_traffic_snapshot", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_snapshot_reads_cc_sessions_from_the_session_start_counter():
    snap = _snapshot_module()
    assert snap._cc_sessions_fields({"session_start_cc": 312, "session_starters_cc": 240}) == {
        "cc_sessions": 312, "cc_sessions_source": "session_start",
        "cc_session_starters": 240, "owner_cc_sessions": ""}
    # Before the counter exists (key missing): the nginx 400 proxy, tagged as such.
    assert snap._cc_sessions_fields({"session_start_cc": None}) == {
        "cc_sessions_source": "nginx_400"}
    # The deploy day's count is partial: not used before the first full day.
    assert snap._cc_sessions_fields({"session_start_cc": 4}, "2026-10-21") == {
        "cc_sessions_source": "nginx_400"}
    assert snap._cc_sessions_fields({"session_start_cc": 4}, "2026-10-22")[
        "cc_sessions_source"] == "session_start"
    assert {"cc_sessions_source", "cc_session_starters"} <= set(snap.COLUMNS)


def test_snapshot_rewrites_old_rows_under_the_new_header(tmp_path):
    snap = _snapshot_module()
    path = tmp_path / "traffic.csv"
    path.write_text("day,cc_sessions\n2026-10-19,1903\n")
    snap.write_row({"day": "2026-10-22", "cc_sessions": 300,
                    "cc_sessions_source": "session_start"}, str(path))
    lines = path.read_text().splitlines()
    assert lines[0].split(",") == snap.COLUMNS
    rows = {r.split(",")[0]: r for r in lines[1:]}
    assert set(rows) == {"2026-10-19", "2026-10-22"}
    col = snap.COLUMNS.index("cc_sessions_source")
    assert rows["2026-10-22"].split(",")[col] == "session_start"
    assert rows["2026-10-19"].split(",")[col] == ""


def test_reach_fields_count_seven_days_and_retention():
    snapshot = _snapshot_module()
    seen = {
        "regular": ["2026-10-20", "2026-11-10"],
        "new_d7": ["2026-11-03", "2026-11-10"],
        "lost_d7": ["2026-11-03", "2026-11-03"],
        "new_d1": ["2026-11-09", "2026-11-09"],
        "owner": ["2026-11-03", "2026-11-10"],
    }
    checked = {"regular": "2026-11-04", "old": "2026-11-03", "owner": "2026-11-10"}
    today = {"regular", "new_d7", "owner"}
    fields = snapshot._reach_fields(seen, checked, today, "2026-11-10", {"owner"})
    # 11-04 is inside the window and 11-03 is not.
    assert fields["cc_machines_7d"] == 3
    assert fields["checked_machines_7d"] == 1
    assert (fields["d7_cohort"], fields["d7_returned"]) == (2, 1)
    assert (fields["d1_cohort"], fields["d1_returned"]) == (1, 0)


def test_reach_fields_week_window_retention_counts_any_later_day():
    """d7w_returned counts a cohort machine back on any day after its first, through this
    day; d7_returned only counts it back on this exact day. Owner is left out of both."""
    snapshot = _snapshot_module()
    day = "2026-11-10"
    seen = {
        # first seen day0 (11-03), back on day3 only: d7w yes, d7 no
        "back_day3": ["2026-11-03", "2026-11-06"],
        # back today: both
        "back_today": ["2026-11-03", day],
        # never back
        "gone": ["2026-11-03", "2026-11-03"],
        # owner, back today: excluded everywhere
        "owner": ["2026-11-03", day],
        # older machine, not in the cohort
        "regular": ["2026-10-20", day],
        # first seen today: not returning
        "brand_new": [day, day],
    }
    today = {"back_today", "owner", "regular", "brand_new"}
    fields = snapshot._reach_fields(seen, {}, today, day, {"owner"})
    assert (fields["d7_cohort"], fields["d7_returned"]) == (3, 1)
    assert (fields["d7w_cohort"], fields["d7w_returned"]) == (3, 2)
    # today's non-owner machines (3) minus the one first seen today
    assert fields["returning_machines"] == 2


def test_reach_fields_week_window_ignores_a_last_seen_past_the_day():
    """On a re-run of an older day, a last_seen past that day is not counted as a return
    (it may fall outside the window); being in that day's log still counts."""
    snapshot = _snapshot_module()
    day = "2026-11-10"
    seen = {"later_only": ["2026-11-03", "2026-11-12"],
            "later_and_today": ["2026-11-03", "2026-11-12"]}
    fields = snapshot._reach_fields(seen, {}, {"later_and_today"}, day, set())
    assert (fields["d7w_cohort"], fields["d7w_returned"]) == (2, 1)


def test_activation_fields_returning_machines_excl_cloud():
    snap = _snapshot_module()
    day = "2026-11-20"
    seen = {"laptop": ["2026-11-01", day], "cloudbox": ["2026-11-01", day],
            "fresh": [day, day], "owner": ["2026-11-01", day]}
    today = {"laptop", "cloudbox", "fresh", "owner"}
    out = snap._activation_fields(seen, {}, {}, {"cloudbox"}, today, set(), day, {"owner"})
    assert out["returning_machines_excl_cloud"] == 1  # laptop only


def test_retention_window_columns_append_at_the_end():
    snap = _snapshot_module()
    new = ["d7w_cohort", "d7w_returned", "returning_machines",
           "returning_machines_excl_cloud"]
    # Appended after cc_machines_plugin/checked_machines_plugin, before the Codex columns.
    start = snap.COLUMNS.index("checked_machines_plugin") + 1
    assert snap.COLUMNS[start:start + len(new)] == new
    for col in new:
        assert col in md._TRAFFIC_INT_COLUMNS, col
    # The old columns keep their place, so earlier rows line up.
    assert snap.COLUMNS.index("d7_returned") < snap.COLUMNS.index("cc_machines_plugin")


def test_snapshot_columns_cover_the_new_surfaces_and_checks():
    snap = _snapshot_module()
    new = [f"calls_{s}" for s in ("cursor", "vscode", "codex", "grok", "gemini")] + [
        f"checks_{s}" for s in ("claude", "claude_code", "chatgpt", "cursor", "vscode",
                                "codex", "grok", "gemini", "other", "total")]
    for col in new:
        assert col in snap.COLUMNS, col
        assert col in md._TRAFFIC_INT_COLUMNS, col


def test_snapshot_redis_program_reads_checks_and_leaves_pre_counter_days_empty(monkeypatch,
                                                                               capsys):
    """checks_<surface>: the counter's value; zero on a day with no calls; empty (None)
    on a day with calls but no counter yet, so the dashboard falls back to calls."""
    import sys

    snap = _snapshot_module()
    day = "2026-11-12"
    store = {
        f"ag:metrics:mcp:calls:total:{day}": b"9",
        f"ag:metrics:mcp:calls:total:claude-code:{day}": b"5",
        f"ag:metrics:mcp:calls:total:cursor:{day}": b"4",
        f"ag:metrics:mcp:checks:{day}": b"7",
        f"ag:metrics:mcp:checks:claude-code:{day}": b"4",
        # cursor had calls but no checks key: pre-counter style -> None
    }

    class _R:
        async def get(self, key):
            return store.get(key)

        async def pfcount(self, *keys):
            return 0

    monkeypatch.setattr("src.redis_client.get_redis", lambda: _R())
    monkeypatch.setattr(sys, "argv", ["-", day])
    exec(compile(snap.REDIS_PROGRAM, "<redis>", "exec"), {"__name__": "__main__"})
    import json

    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert out["checks_total"] == 7 and out["checks_claude-code"] == 4
    assert out["checks_cursor"] is None
    assert out["checks_vscode"] == 0 and out["calls_codex"] == 0


@pytest.mark.parametrize("ua,group", [
    ("claude-code/2.1.287 (cli)", "cli"),
    ("claude-code/2.1.286 (claude-vscode, agent-sdk/0.3.286)", "cli"),
    ("claude-code/2.1.284 (claude-desktop, agent-sdk/0.3.284)", "desktop"),
    ("claude-code/2.1.286 (local-agent, agent-sdk/0.3.286)", "desktop"),
    ("claude-code/2.1.285 (sdk-cli)", "sdk"),
    ("claude-code/2.1.280 (sdk-ts, agent-sdk/0.3.280)", "sdk"),
    ("claude-code/2.1.290 (remote, agent-sdk/0.3.290)", "cloud"),
    ("claude-code/2.1.290 (remote-agent)", "cloud"),
    ("claude-code/2.1.290", "other"),
    ("claude-code/2.1.290 (something-new)", "other"),
])
def test_snapshot_entrypoint_groups(ua, group):
    assert _snapshot_module().entrypoint_group(ua) == group


def test_activation_fields_drop_cloud_and_count_new_machines_that_see_a_verdict():
    snap = _snapshot_module()
    day = "2026-11-20"
    seen = {
        "laptop": ["2026-11-01", day],
        "cloudbox": ["2026-11-01", day],
        "new_checked": [day, day],
        "new_unchecked": [day, day],
        "d7_checked": ["2026-11-13", "2026-11-14"],
        "d7_late": ["2026-11-13", "2026-11-13"],
        "d7_never": ["2026-11-13", "2026-11-13"],
        "owner": [day, day],
    }
    checked_last = {"laptop": day, "cloudbox": day, "new_checked": day, "owner": day}
    first_checked = {"d7_checked": "2026-11-15", "d7_late": day, "new_checked": day,
                     "owner": day}
    out = snap._activation_fields(
        seen, checked_last, first_checked, {"cloudbox"},
        {"laptop", "cloudbox", "new_checked", "new_unchecked", "owner"},
        {"laptop", "cloudbox", "new_checked", "owner"}, day, {"owner"})
    assert out["cc_machines_7d_excl_cloud"] == 4  # laptop, the two new, d7_checked (11-14)
    assert out["checked_machines_7d_excl_cloud"] == 2  # laptop, new_checked
    assert out["new_checked_same_day"] == 1
    assert out["d7_cohort_checked"] == 1  # checked on 11-15; 11-20 is too late


def test_rolling_drops_old_entries():
    snap = _snapshot_module()
    assert snap._rolling({"a": "2026-10-01", "b": "2026-11-19", "c": 3}, "2026-11-20", 30) == {
        "b": "2026-11-19"}


@pytest.mark.parametrize("ua,codex", [
    ("agentavow-precheck/0.1.44 (plugin; codex)", True),
    ("agentavow-preinstall/0.1.44 (plugin; codex)", True),
    ("agentavow-precheck/0.1.44 (manual; codex)", True),
    ("agentavow-precheck/0.1.44 (plugin)", False),
    ("agentavow-preinstall/0.1.44 (plugin)", False),
    ("agentavow-gate/0.1.44 (plugin)", False),
    ("codex_cli_rs/0.169 (Mac OS; codex)", False),  # not one of the plugin's hooks
    ("agentavow-precheck/0.1.44 (plugin; codexy)", False),
])
def test_snapshot_tells_codex_plugin_requests_apart(ua, codex):
    assert _snapshot_module().is_codex_plugin_request(ua) is codex


def _run_snapshot(snap, monkeypatch, tmp_path, rows, owner=frozenset(), day="2026-11-20"):
    for name in ("SEEN_PATH", "CHECKED_PATH", "FIRST_CHECKED_PATH", "CLOUD_PATH",
                 "CODEX_CHECKED_PATH", "FIRST_PLUGIN_PATH"):
        monkeypatch.setattr(snap, name, str(tmp_path / f"{name}.json"))
    monkeypatch.setattr(snap, "DATA", str(tmp_path))
    monkeypatch.setattr(snap, "_nginx_rows", lambda since_hours: rows)
    monkeypatch.setattr(snap, "_owner_ips", lambda: set(owner))
    monkeypatch.setattr(snap, "_salt", lambda: "test-salt")
    monkeypatch.setattr(snap, "_redis_counts", lambda d: {})
    return snap.snapshot(day, 24)


def _log(ip: str, ua: str, day: str = "2026-11-20") -> dict:
    return {"time": f"{day}T10:00:00+00:00", "remote_addr": ip, "http_user_agent": ua,
            "request": "GET /api/v1/public/scan/x HTTP/1.1", "status": 200}


def test_snapshot_counts_codex_plugin_machines_apart_from_claude_code(monkeypatch, tmp_path):
    snap = _snapshot_module()
    rows = [
        _log("10.0.0.1", "agentavow-precheck/0.1.44 (plugin)"),            # Claude Code
        _log("10.0.0.2", "agentavow-preinstall/0.1.44 (plugin)"),          # Claude Code
        _log("10.0.0.3", "agentavow-precheck/0.1.44 (plugin; codex)"),     # Codex
        _log("10.0.0.3", "agentavow-preinstall/0.1.44 (plugin; codex)"),   # Codex, again
        _log("10.0.0.4", "agentavow-preinstall/0.1.44 (plugin; codex)"),   # Codex
        _log("10.0.0.9", "agentavow-precheck/0.1.44 (plugin; codex)"),     # owner, Codex
    ]
    row = _run_snapshot(snap, monkeypatch, tmp_path, rows, owner={"10.0.0.9"})
    assert row["codex_plugin_machines"] == 2  # 10.0.0.3 and .4; the owner is left out
    assert row["codex_plugin_reqs"] == 3
    assert row["codex_checked_machines_7d"] == 2
    # The Claude Code counts see only the untagged requests.
    assert (row["hook_machines_nginx"], row["hook_reqs"]) == (1, 1)
    assert (row["preinstall_machines"], row["preinstall_reqs"]) == (1, 1)
    assert (row["checked_machines"], row["checked_machines_excl_owner"]) == (2, 2)
    assert row["checked_machines_7d"] == 2
    assert row["owner_hook_reqs"] == 0


def test_snapshot_codex_checked_machines_7d_rolls_over_the_week(monkeypatch, tmp_path):
    snap = _snapshot_module()
    first = [_log("10.0.0.3", "agentavow-precheck/0.1.44 (plugin; codex)", "2026-11-18")]
    _run_snapshot(snap, monkeypatch, tmp_path, first, day="2026-11-18")
    second = [_log("10.0.0.4", "agentavow-precheck/0.1.44 (plugin; codex)", "2026-11-20")]
    row = _run_snapshot(snap, monkeypatch, tmp_path, second, day="2026-11-20")
    assert row["codex_plugin_machines"] == 1
    assert row["codex_checked_machines_7d"] == 2  # .3 two days ago, .4 today
    later = _run_snapshot(snap, monkeypatch, tmp_path, [], day="2026-11-25")
    assert later["codex_checked_machines_7d"] == 1  # 11-18 has left the 7-day window


def test_codex_plugin_columns_append_at_the_end():
    snap = _snapshot_module()
    new = ["codex_plugin_machines", "codex_plugin_reqs", "codex_checked_machines_7d"]
    # Appended after returning_machines_excl_cloud, before the plugin/connector split.
    start = snap.COLUMNS.index("returning_machines_excl_cloud") + 1
    assert snap.COLUMNS[start:start + len(new)] == new
    for col in new:
        assert col in md._TRAFFIC_INT_COLUMNS, col


_SPLIT_COLUMNS = [
    "d1_cohort_plugin", "d1_returned_plugin", "d1_cohort_connector", "d1_returned_connector",
    "d7w_cohort_plugin", "d7w_returned_plugin", "d7w_cohort_connector",
    "d7w_returned_connector",
]


_GROK_GEMINI_COLUMNS = [
    "calls_grok", "callers_grok", "calls_gemini", "callers_gemini",
    "checks_grok", "checks_gemini",
]


def test_plugin_connector_split_columns_append_at_the_end():
    """Each batch of new columns goes after the last one, so earlier rows line up."""
    snap = _snapshot_module()
    assert snap.COLUMNS[-len(_GROK_GEMINI_COLUMNS):] == _GROK_GEMINI_COLUMNS
    i = snap.COLUMNS.index(_SPLIT_COLUMNS[0])
    assert snap.COLUMNS[i:i + len(_SPLIT_COLUMNS)] == _SPLIT_COLUMNS
    assert snap.COLUMNS[i - 1] == "codex_checked_machines_7d"
    assert snap.COLUMNS[i + len(_SPLIT_COLUMNS)] == _GROK_GEMINI_COLUMNS[0]
    for col in _SPLIT_COLUMNS:
        assert col in md._TRAFFIC_INT_COLUMNS, col


def test_cohort_split_by_plugin_signal_on_the_first_day():
    snap = _snapshot_module()
    day = "2026-12-10"
    d7, d1 = "2026-12-03", "2026-12-09"
    seen = {
        # d7 cohort
        "plug_back": [d7, "2026-12-06"],     # hook on day one, back on day 3
        "plug_gone": [d7, d7],               # hook on day one, never back
        "late_plug": [d7, day],              # hook first ran later: still connector
        "conn_back": [d7, day],              # never ran the hook, back today
        "conn_gone": [d7, d7],
        "owner": [d7, day],                  # excluded everywhere
        # d1 cohort
        "d1_plug": [d1, day],
        "d1_conn": [d1, d1],
        # older, in no cohort
        "regular": ["2026-11-20", day],
    }
    first_checked = {"plug_back": d7, "plug_gone": d7, "late_plug": "2026-12-05",
                     "owner": d7, "d1_plug": d1, "regular": "2026-11-20"}
    today = {"late_plug", "conn_back", "owner", "d1_plug", "regular"}
    out = snap._cohort_split_fields(seen, first_checked, today, day, {"owner"})
    assert out == {
        "d1_cohort_plugin": 1, "d1_returned_plugin": 1,
        "d1_cohort_connector": 1, "d1_returned_connector": 0,
        "d7w_cohort_plugin": 2, "d7w_returned_plugin": 1,
        "d7w_cohort_connector": 3, "d7w_returned_connector": 2,
    }
    # Each pair sums to the unsplit _reach_fields columns.
    reach = snap._reach_fields(seen, {}, today, day, {"owner"})
    assert out["d7w_cohort_plugin"] + out["d7w_cohort_connector"] == reach["d7w_cohort"]
    assert out["d7w_returned_plugin"] + out["d7w_returned_connector"] == reach["d7w_returned"]
    assert out["d1_cohort_plugin"] + out["d1_cohort_connector"] == reach["d1_cohort"]
    assert out["d1_returned_plugin"] + out["d1_returned_connector"] == reach["d1_returned"]


def test_snapshot_writes_the_split_from_the_first_checked_file(monkeypatch, tmp_path):
    snap = _snapshot_module()

    def mcp(ip, day):
        return {"time": f"{day}T10:00:00+00:00", "remote_addr": ip,
                "http_user_agent": "claude-code/2.1.0 (cli)",
                "request": "POST /mcp HTTP/1.1", "status": 200}

    # Day one: .1 connects and its hook checks; .2 connects with the connector only.
    _run_snapshot(snap, monkeypatch, tmp_path, [
        mcp("10.0.0.1", "2026-12-09"), mcp("10.0.0.2", "2026-12-09"),
        _log("10.0.0.1", "agentavow-precheck/0.1.59 (plugin)", "2026-12-09"),
    ], day="2026-12-09")
    # Next day only .1 comes back.
    row = _run_snapshot(snap, monkeypatch, tmp_path, [mcp("10.0.0.1", "2026-12-10")],
                        day="2026-12-10")
    assert (row["d1_cohort_plugin"], row["d1_returned_plugin"]) == (1, 1)
    assert (row["d1_cohort_connector"], row["d1_returned_connector"]) == (1, 0)
    assert (row["d1_cohort"], row["d1_returned"]) == (2, 1)
    for col in _SPLIT_COLUMNS:
        assert row[col] != "", col


def _mcp(ip, day, path="/mcp"):
    return {"time": f"{day}T10:00:00+00:00", "remote_addr": ip,
            "http_user_agent": "claude-code/2.1.0 (cli)",
            "request": f"POST {path} HTTP/1.1", "status": 200}


@pytest.mark.parametrize("signal", ["via_plugin", "active_ping"])
def test_ip_changed_plugin_user_with_a_cached_check_counts_as_plugin(monkeypatch, tmp_path,
                                                                      signal):
    """A long-time plugin user shows up on a new address. Its session-start check is
    answered from the local cache, so no agentavow-precheck request is sent; the plugin's
    own connector (?via=plugin) or its daily active request still marks it as plugin. A
    hand-added connector on another new address stays connector only."""
    snap = _snapshot_module()
    d0 = "2026-12-09"
    rows = [_mcp("10.0.0.5", d0), _mcp("10.0.0.6", d0)]  # .6: connector only
    if signal == "via_plugin":
        rows[0] = _mcp("10.0.0.5", d0, "/mcp?via=plugin")
    else:
        rows.append({"time": f"{d0}T10:00:01+00:00", "remote_addr": "10.0.0.5",
                     "http_user_agent": "agentavow-active/0.1.59",
                     "request": "POST /api/v1/public/plugin/active HTTP/1.1",
                     "status": 204})
    _run_snapshot(snap, monkeypatch, tmp_path, rows, day=d0)
    row = _run_snapshot(snap, monkeypatch, tmp_path,
                        [_mcp("10.0.0.5", "2026-12-10"), _mcp("10.0.0.6", "2026-12-10")],
                        day="2026-12-10")
    assert (row["d1_cohort_plugin"], row["d1_returned_plugin"]) == (1, 1)
    assert (row["d1_cohort_connector"], row["d1_returned_connector"]) == (1, 1)
    # No hook check was sent, so the old hook-only test would have missed it.
    assert row["checked_machines"] == 0


def test_first_plugin_file_is_seeded_from_first_checked(monkeypatch, tmp_path):
    """On its first run the new file takes every machine the hook already checked, so a
    cohort first seen before the deploy is split the same way as before."""
    import json

    snap = _snapshot_module()
    first_checked = tmp_path / "FIRST_CHECKED_PATH.json"
    seen = tmp_path / "SEEN_PATH.json"
    h = snap.hashlib.sha256(b"test-salt|10.0.0.7").hexdigest()[:24]
    first_checked.write_text(json.dumps({h: "2026-12-09"}))
    seen.write_text(json.dumps({h: ["2026-12-09", "2026-12-09"]}))
    row = _run_snapshot(snap, monkeypatch, tmp_path, [_mcp("10.0.0.7", "2026-12-10")],
                        day="2026-12-10")
    assert (row["d1_cohort_plugin"], row["d1_returned_plugin"]) == (1, 1)
    assert row["d1_cohort_connector"] == 0
    stored = json.loads((tmp_path / "FIRST_PLUGIN_PATH.json").read_text())
    assert stored[h] == "2026-12-09"


async def test_split_columns_are_null_on_older_rows(redis):
    redis.hashes[f"ag:metrics:traffic:{_day(1)}"] = _row(_day(1), 100, d7w_cohort=50,
                                                         d7w_returned=15)
    redis.hashes[f"ag:metrics:traffic:{_day(0)}"] = _row(
        _day(0), 120, d7w_cohort=60, d7w_returned=18, d7w_cohort_plugin=10,
        d7w_returned_plugin=4, d7w_cohort_connector=50, d7w_returned_connector=14)
    async with AsyncClient(transport=ASGITransport(app=_app()), base_url="http://t") as c:
        res = await c.get("/api/v1/admin/metrics/traffic", params={"days": 2})
    body = res.json()
    s = body["series"]
    assert s["d7w_cohort_plugin"] == [None, 10]
    assert s["d7w_returned_plugin"] == [None, 4]
    assert s["d7w_cohort_connector"] == [None, 50]
    assert s["d7w_returned_connector"] == [None, 14]
    assert "d7w_cohort_plugin" not in body["rows"][0]
    assert body["rows"][1]["d7w_returned_connector"] == 14
    assert any("d7w_cohort_connector" in n for n in body["notes"])


def test_snapshot_per_surface_calls_add_up_to_the_total(monkeypatch, capsys):
    """Every surface the server counts has a calls_ column, so they sum to calls_total
    (Grok Build and Gemini CLI were missing after #651)."""
    import json
    import sys

    snap = _snapshot_module()
    day = "2026-12-11"
    per = {"claude": 1, "claude-code": 2, "chatgpt": 3, "cursor": 4, "vscode": 5,
           "codex": 6, "grok": 7, "gemini": 8, "other": 9}
    store = {f"ag:metrics:mcp:calls:total:{s}:{day}": str(n).encode() for s, n in per.items()}
    store[f"ag:metrics:mcp:calls:total:{day}"] = str(sum(per.values())).encode()

    class _R:
        async def get(self, key):
            return store.get(key)

        async def pfcount(self, *keys):
            return 0

    monkeypatch.setattr("src.redis_client.get_redis", lambda: _R())
    monkeypatch.setattr(sys, "argv", ["-", day])
    exec(compile(snap.REDIS_PROGRAM, "<redis>", "exec"), {"__name__": "__main__"})
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    cols = [c for c in snap.COLUMNS if c.startswith("calls_") and c != "calls_total"]
    row = {k.replace("-", "_"): v for k, v in out.items()}
    assert sum(row[c] for c in cols) == row["calls_total"] == 45
    for c in ("calls_grok", "calls_gemini", "callers_grok", "callers_gemini"):
        assert c in md._TRAFFIC_INT_COLUMNS, c


def test_snapshot_state_files_are_written_atomically(tmp_path, monkeypatch):
    """A failed write leaves the old state file whole, and no temp file behind."""
    import json
    import os

    snap = _snapshot_module()
    path = tmp_path / "state.json"
    snap._write_json(str(path), {"a": "2026-12-10"})
    assert json.loads(path.read_text()) == {"a": "2026-12-10"}

    def boom(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", boom)
    try:
        snap._write_json(str(path), {"b": "2026-12-11"})
    except OSError:
        pass
    assert json.loads(path.read_text()) == {"a": "2026-12-10"}
    assert [p.name for p in tmp_path.iterdir()] == ["state.json"]


def test_snapshot_salt_is_owner_only(tmp_path, monkeypatch):
    import os
    import stat

    snap = _snapshot_module()
    monkeypatch.setattr(snap, "DATA", str(tmp_path))
    monkeypatch.setattr(snap, "SALT_PATH", str(tmp_path / ".salt"))
    salt = snap._salt()
    assert len(salt) == 64
    assert stat.S_IMODE(os.stat(tmp_path / ".salt").st_mode) == 0o600
    assert snap._salt() == salt
    assert [p.name for p in tmp_path.iterdir()] == [".salt"]  # no temp file left


def test_snapshot_existing_loose_salt_is_tightened_and_kept(tmp_path, monkeypatch):
    import os
    import stat

    snap = _snapshot_module()
    salt_path = tmp_path / ".salt"
    salt_path.write_text("a" * 64)
    os.chmod(salt_path, 0o644)
    monkeypatch.setattr(snap, "DATA", str(tmp_path))
    monkeypatch.setattr(snap, "SALT_PATH", str(salt_path))
    assert snap._salt() == "a" * 64
    assert stat.S_IMODE(os.stat(salt_path).st_mode) == 0o600


def test_snapshot_empty_salt_is_refused(tmp_path, monkeypatch):
    import pytest as _pytest

    snap = _snapshot_module()
    salt_path = tmp_path / ".salt"
    salt_path.write_text("")
    monkeypatch.setattr(snap, "DATA", str(tmp_path))
    monkeypatch.setattr(snap, "SALT_PATH", str(salt_path))
    with _pytest.raises(SystemExit):
        snap._salt()


def test_snapshot_salt_race_keeps_the_first_one(tmp_path, monkeypatch):
    """Another run links its salt in between our check and our link: ours is dropped
    and both read the winner's."""
    import os

    snap = _snapshot_module()
    salt_path = tmp_path / ".salt"
    monkeypatch.setattr(snap, "DATA", str(tmp_path))
    monkeypatch.setattr(snap, "SALT_PATH", str(salt_path))
    real_link = os.link

    def link_after_winner(src, dst):
        salt_path.write_text("w" * 64)
        os.chmod(salt_path, 0o600)
        return real_link(src, dst)

    monkeypatch.setattr(os, "link", link_after_winner)
    assert snap._salt() == "w" * 64
    assert [p.name for p in tmp_path.iterdir()] == [".salt"]
