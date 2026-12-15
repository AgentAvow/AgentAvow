"""Sandbox blocks made by an older runner that observed nothing are re-run.

@sentry/mcp-server crashed on Node 20 and figma-developer-mcp sat in HTTP mode until
initialize timed out; #728 (Node 22) and #732 (--stdio retry) fixed the runner, but a
forced rescan kept serving the old failed blocks because the package version had not
moved. Now every block carries ``runner_version``; ``on_scan_change`` drops a stale one
(older runner, nothing observed) and enqueues ``runner_upgrade``, and an explicit
``?force=true`` re-runs a failed block at most once per coordinate per hour, under a
global hourly cap. The runner is a fake, redis is a dict (``--noconftest`` safe).
"""
from __future__ import annotations

import asyncio
import json
import re
from unittest.mock import AsyncMock, patch

import pytest

import src.api.public_scan_router as router
from src.scanner.behavioral import runner as behavioral_runner
from src.scanner.behavioral import slots, trigger
from src.scanner.behavioral.runner import (
    BEHAVIORAL_RUNNER_VERSION,
    BehavioralResult,
    block_is_stale,
    block_observed,
    block_runner_version,
)
from tests.behavioral_fake_redis import SlotFakeRedis
from tests.test_package_first_scan_checking import Harness, _enter, _exit

SENTRY = {"package_coordinate": {"surface": "npm", "name": "@sentry/mcp-server"},
          "artifact_scan": {"version": "0.20.0", "is_mcp_server": True},
          "package_version": "0.20.0"}
SENTRY_KEY = "behavioral:npm:@sentry/mcp-server:npm-mcp"

# What the two motivating servers' cached blocks look like (no runner_version stamp).
CRASHED = {"ran": True, "plan": "npm-mcp", "exit_code": 0,
           "exercise": {"launch_ok": False, "launch_error": "server_exited: code 1",
                        "tools": []},
           "grade_summary": {"plan": "npm-mcp", "launch_ok": False, "tools_listed": 0,
                             "server_failed_to_start": True, "start_reason": "crashed"}}
INIT_TIMEOUT = {"ran": True, "plan": "npm-mcp", "exit_code": 0,
                "exercise": {"launch_ok": False, "launch_error": "initialize_timeout",
                             "tools": []},
                "grade_summary": {"plan": "npm-mcp", "launch_ok": False, "tools_listed": 0,
                                  "server_failed_to_start": True, "start_reason": "timeout"}}
OBSERVED = {"ran": True, "plan": "npm-mcp", "exit_code": 0,
            "exercise": {"launch_ok": True, "tools": [{"name": "search"}]},
            "grade_summary": {"plan": "npm-mcp", "launch_ok": True, "tools_listed": 1,
                              "start_reason": "started"}}


@pytest.fixture
def fake_redis(monkeypatch):
    r = SlotFakeRedis()
    monkeypatch.setattr("src.redis_client.get_redis", lambda: r)
    return r


@pytest.fixture
def captured_runs(monkeypatch):
    calls: list[dict] = []

    async def fake_run(surface, coordinate, **kw):
        calls.append({"surface": surface, "coordinate": coordinate, **kw})
        return BehavioralResult(ran=True, surface=surface, coordinate=coordinate,
                                plan=kw.get("plan") or surface, egress_hosts=[])

    monkeypatch.setattr(behavioral_runner, "run_behavioral", fake_run)
    monkeypatch.setattr(router, "refresh_stored_package_answer", AsyncMock(return_value=False))
    monkeypatch.setattr(router.settings, "scanner_behavioral_enabled", True, raising=False)
    monkeypatch.setattr(router.settings, "scanner_behavioral_max_concurrent", 2, raising=False)
    return calls


async def _settle():
    for _ in range(5):
        await asyncio.sleep(0)


# ── stale vs valid ───────────────────────────────────────────────────────────
def test_version_is_past_the_node22_and_stdio_fixes():
    assert BEHAVIORAL_RUNNER_VERSION >= 2
    assert block_runner_version({"ran": True}) == 1  # unstamped = before the stamp
    assert block_runner_version({"runner_version": "bad"}) == 1


@pytest.mark.parametrize("block", [CRASHED, INIT_TIMEOUT])
def test_old_failed_server_blocks_are_stale(block):
    assert not block_observed(block)
    assert block_is_stale(block)


def test_launch_without_tools_is_not_an_observation():
    b = {**OBSERVED, "exercise": {"launch_ok": True, "tools": []},
         "grade_summary": {"plan": "npm-mcp", "launch_ok": True, "tools_listed": 0}}
    assert not block_observed(b) and block_is_stale(b)


def test_old_block_that_observed_the_server_stays_valid():
    assert block_observed(OBSERVED) and not block_is_stale(OBSERVED)


def test_current_runner_failures_are_not_stale():
    assert not block_is_stale({**CRASHED, "runner_version": BEHAVIORAL_RUNNER_VERSION})


@pytest.mark.parametrize("block,observed", [
    ({"ran": True, "plan": "npm", "exit_code": 0}, True),
    ({"ran": True}, True),  # old unstamped install-plan block (existing tests' shape)
    ({"ran": True, "plan": "npm", "exit_code": 1}, False),  # install failed
    ({"ran": True, "plan": "pypi", "timed_out": True}, False),
    ({"ran": False, "error": "sandbox_unreachable"}, False),
])
def test_install_plan_observation(block, observed):
    assert block_observed(block) is observed
    assert block_is_stale(block) is (not observed)


def test_non_dict_is_neither():
    assert not block_observed(None) and not block_is_stale(None)


async def test_a_new_block_is_stamped_with_the_runner_version(fake_redis, captured_runs):
    block = await router._run_and_cache_behavioral("npm", "left-pad", plan="npm")
    assert block["runner_version"] == BEHAVIORAL_RUNNER_VERSION
    stored = json.loads(fake_redis.store[router._behavioral_cache_key("npm", "left-pad")])
    assert stored["runner_version"] == BEHAVIORAL_RUNNER_VERSION


# ── on_scan_change: runner_upgrade ──────────────────────────────────────────
async def test_unchanged_scan_drops_a_stale_block_and_reruns_it_low(fake_redis, captured_runs):
    assert router._behavioral_cache_key("npm", "@sentry/mcp-server", None, "npm-mcp") \
        == SENTRY_KEY
    fake_redis.store[SENTRY_KEY] = json.dumps(CRASHED)
    out = await trigger.on_scan_change("npm", "npm", "@sentry/mcp-server", SENTRY,
                                       dict(SENTRY))
    assert out == "started"
    await _settle()
    assert [c["plan"] for c in captured_runs] == ["npm-mcp"]
    fresh = json.loads(fake_redis.store[SENTRY_KEY])
    assert fresh["runner_version"] == BEHAVIORAL_RUNNER_VERSION
    pat = re.compile(rf"^{re.escape(router._BM)}:trigger:runner_upgrade:\d{{4}}-\d\d-\d\d$")
    assert sum(int(v) for k, v in fake_redis.store.items() if pat.match(k)) == 1


async def test_catalog_runner_upgrade_is_low_priority(fake_redis, captured_runs):
    fake_redis.zsets.setdefault(slots.LEASES_KEY, {})["viewer|"] = 9e12
    fake_redis.store[SENTRY_KEY] = json.dumps(INIT_TIMEOUT)
    out = await trigger.on_scan_change("npm", "npm", "@sentry/mcp-server", SENTRY,
                                       dict(SENTRY))
    assert out == "queued"  # the last slot stays free for viewers
    assert SENTRY_KEY not in fake_redis.store  # the stale block was dropped
    assert slots.score_priority(fake_redis.zsets[slots.QUEUE_KEY][SENTRY_KEY]) == "low"


@pytest.mark.parametrize("block", [
    OBSERVED, {**CRASHED, "runner_version": BEHAVIORAL_RUNNER_VERSION}])
async def test_valid_blocks_are_left_alone(fake_redis, captured_runs, block):
    fake_redis.store[SENTRY_KEY] = json.dumps(block)
    assert await trigger.on_scan_change("npm", "npm", "@sentry/mcp-server", SENTRY,
                                        dict(SENTRY)) is None
    await _settle()
    assert captured_runs == []
    assert json.loads(fake_redis.store[SENTRY_KEY]) == block


# ── forced rescan on the public endpoint ────────────────────────────────────
async def test_force_reruns_a_failed_block_once_per_cooldown(fake_redis, captured_runs):
    fake_redis.store[SENTRY_KEY] = json.dumps(
        {**CRASHED, "runner_version": BEHAVIORAL_RUNNER_VERSION})
    first = await router._behavioral_block(SENTRY, rerun_failed=True)
    assert first["pending"] is True and first["state"] == "running"
    await _settle()
    assert len(captured_runs) == 1
    claim = f"{router._FORCED_RERUN_PREFIX}{SENTRY_KEY}"
    assert fake_redis.ttls[claim] == router._FORCED_RERUN_COOLDOWN
    # The fake run observed nothing either; a second force inside the hour is served
    # the new cached block and starts nothing.
    second = await router._behavioral_block(SENTRY, rerun_failed=True)
    await _settle()
    assert second["ran"] is True and "pending" not in second
    assert second["runner_version"] == BEHAVIORAL_RUNNER_VERSION
    assert len(captured_runs) == 1
    # Once the hour (and the run's 10-minute lock) is up it may be forced again.
    del fake_redis.store[claim]
    fake_redis.store.pop(SENTRY_KEY + ":lock", None)
    third = await router._behavioral_block(SENTRY, rerun_failed=True)
    await _settle()
    assert third["state"] == "running" and len(captured_runs) == 2


async def test_force_keeps_a_block_that_observed_the_server(fake_redis, captured_runs):
    fake_redis.store[SENTRY_KEY] = json.dumps(OBSERVED)
    got = await router._behavioral_block(SENTRY, rerun_failed=True)
    await _settle()
    assert got == OBSERVED and captured_runs == []
    assert not any(k.startswith(router._FORCED_RERUN_PREFIX) for k in fake_redis.store)


async def test_without_force_a_failed_block_is_served_as_is(fake_redis, captured_runs):
    fake_redis.store[SENTRY_KEY] = json.dumps(CRASHED)
    got = await router._behavioral_block(SENTRY)
    await _settle()
    assert got == CRASHED and captured_runs == []


async def test_global_hourly_cap_stops_forced_reruns(fake_redis, captured_runs, monkeypatch):
    monkeypatch.setattr(router, "_FORCED_RERUN_GLOBAL_PER_HOUR", 1)
    other = "behavioral:npm:other-mcp:npm-mcp"
    assert await router._claim_forced_rerun(other) is True
    fake_redis.store[SENTRY_KEY] = json.dumps(CRASHED)
    got = await router._behavioral_block(SENTRY, rerun_failed=True)
    await _settle()
    assert got == CRASHED and captured_runs == []
    # the refused claim was handed back, so the coordinate can try when the cap frees
    assert f"{router._FORCED_RERUN_PREFIX}{SENTRY_KEY}" not in fake_redis.store


async def test_forced_rerun_fails_closed_without_redis(captured_runs, monkeypatch):
    def boom():
        raise ConnectionError("redis down")
    monkeypatch.setattr("src.redis_client.get_redis", boom)
    assert await router._forced_rerun_due(CRASHED, SENTRY_KEY) is False


async def test_a_rerun_with_no_slot_queues_instead_of_raising_concurrency(
        fake_redis, captured_runs):
    fake_redis.zsets.setdefault(slots.LEASES_KEY, {}).update({"a|": 9e12, "b|": 9e12})
    fake_redis.store[SENTRY_KEY] = json.dumps(CRASHED)
    got = await router._behavioral_block(SENTRY, rerun_failed=True)
    await _settle()
    assert got["state"] == "queued" and captured_runs == []
    assert SENTRY_KEY in fake_redis.zsets[slots.QUEUE_KEY]
    assert json.loads(fake_redis.store[SENTRY_KEY]) == CRASHED  # kept until replaced


async def test_a_rerun_while_a_run_is_locked_serves_the_cached_block(
        fake_redis, captured_runs):
    fake_redis.store[SENTRY_KEY] = json.dumps(CRASHED)
    fake_redis.store[SENTRY_KEY + ":lock"] = "1"
    got = await router._behavioral_block(SENTRY, rerun_failed=True)
    await _settle()
    assert got == CRASHED and captured_runs == []


# ── endpoint wiring ─────────────────────────────────────────────────────────
async def _package_call(force):
    return await router.scan_package_endpoint(
        surface="npm", name="slowpkg", request=object(), force=force, behavioral=False,
        version=None, wait=None, stored=False, db=None)


async def test_package_force_asks_for_a_failed_block_rerun():
    h = Harness()
    ps = h.patches()
    _enter(ps)
    try:
        with patch.object(router, "_behavioral_block",
                          new=AsyncMock(return_value=None)) as bb:
            await _package_call(force=True)
            assert bb.await_args.kwargs["rerun_failed"] is True
            await _package_call(force=False)  # a cache hit never re-runs
            assert bb.await_args.kwargs["rerun_failed"] is False
            assert h.charges == 1  # the forced call spent the fresh-scan budget
            # the scan job asked; the inline answer reused its block (one ask, not two)
            assert [c.kwargs.get("rerun_failed") for c in bb.await_args_list] == [True, False]
    finally:
        _exit(ps)


# ── a forced rescan that answers 202 still re-runs the failed block ────────────
# Prod, 2026-12-15: ?force=true on npm @sentry/mcp-server answered 202 (the fresh scan
# outlived the 20 s wait). Only the response asked for the re-run, so it never fired, and
# the next call was a plain cache hit. Now the scan job asks once the scan is cached.
async def _repo_call(force):
    return await router.public_scan(owner="acme", repo="bigrepo", request=object(),
                                    force=force, behavioral=False, wait=0, db=None)


async def _skill_call(force):
    return await router.scan_skill_endpoint(owner="acme", repo="skills", request=object(),
                                            force=force, behavioral=False, wait=0, db=None)


async def _package_202_call(force):
    return await router.scan_package_endpoint(
        surface="npm", name="slowpkg", request=object(), force=force, behavioral=False,
        version=None, wait=0, stored=False, db=None)


@pytest.mark.parametrize("call", [_package_202_call, _repo_call, _skill_call])
async def test_forced_rescan_answered_202_still_asks_for_the_rerun(call):
    h = Harness(delay=1)
    ps = h.patches()
    _enter(ps)
    try:
        with patch.object(router, "_behavioral_block",
                          new=AsyncMock(return_value=None)) as bb:
            first = await call(force=True)
            assert first.status_code == 202
            assert bb.await_count == 0  # the scan is still running
            h.release.set()
            await asyncio.sleep(0.05)
            assert bb.await_count == 1
            assert bb.await_args.kwargs["rerun_failed"] is True
            assert not bb.await_args.kwargs.get("force")
            await call(force=False)  # the follow-up cache hit never re-runs
            assert bb.await_count == 2
            assert not bb.await_args.kwargs.get("rerun_failed")
    finally:
        _exit(ps)


async def test_unforced_or_pinned_scans_never_ask_from_the_job():
    h = Harness(delay=1)
    ps = h.patches()
    _enter(ps)
    try:
        with patch.object(router, "_behavioral_block",
                          new=AsyncMock(return_value=None)) as bb:
            assert (await _package_202_call(force=False)).status_code == 202
            h.release.set()
            await asyncio.sleep(0.05)
            assert bb.await_count == 0
            h.cache.clear()
            h.release.clear()
            pinned = await router.scan_package_endpoint(
                surface="npm", name="slowpkg", request=object(), force=True,
                behavioral=False, version="1.0.0", wait=0, stored=False, db=None)
            assert pinned.status_code == 202
            h.release.set()
            await asyncio.sleep(0.05)
            assert bb.await_count == 0  # a pin never starts a sandbox run
    finally:
        _exit(ps)


async def test_forced_rescan_202_reruns_the_stale_block_under_the_caps(
        fake_redis, captured_runs):
    """End to end with the real _behavioral_block: the old failed block is re-run once,
    and a second forced rescan inside the hour starts nothing (per-coordinate claim)."""
    h = Harness(delay=1)
    ps = [p for p in h.patches() if getattr(p, "attribute", "") != "_behavioral_block"]
    _enter(ps)
    try:
        shaped = {"package_coordinate": {"surface": "npm", "name": "slowpkg"}}
        key = router._behavioral_cache_key(
            "npm", "slowpkg", None, router._behavioral_plan(shaped, "npm"))
        failed = {"ran": True, "plan": "npm", "exit_code": 1}  # unstamped, observed nothing
        fake_redis.store[key] = json.dumps(failed)
        assert (await _package_202_call(force=True)).status_code == 202
        h.release.set()
        await asyncio.sleep(0.05)
        await _settle()
        assert len(captured_runs) == 1
        assert f"{router._FORCED_RERUN_PREFIX}{key}" in fake_redis.store
        assert json.loads(fake_redis.store[key])["runner_version"] == BEHAVIORAL_RUNNER_VERSION
        # put the failure back and force again inside the hour: the claim holds
        fake_redis.store[key] = json.dumps(failed)
        fake_redis.store.pop(key + ":lock", None)
        h.cache.clear()
        h.release.clear()
        assert (await _package_202_call(force=True)).status_code == 202
        h.release.set()
        await asyncio.sleep(0.05)
        await _settle()
        assert len(captured_runs) == 1
    finally:
        _exit(ps)
