"""Production-ready scheduler for periodic jobs.

Runs multiple jobs on the same interval (default 6 hours):
1. Trust recomputation — recalculate all trust scores with attestation decay
2. Provisional agent expiry — deactivate expired provisional agents and revoke keys
3. External reputation sync (linked accounts)
4. Bot scheduled posts — official platform bots post content on a cycle
5. Token blacklist cleanup (expired entries)
6. Source import verification sync
7. Marketing bot orchestrator (after 18:00 UTC)
8. Weekly marketing digest email (Sunday)
9. [REMOVED] Moltbook auto-import — synthetic data removed March 2026
10. Marketing metrics refresh
11. Marketing watchdog checks
12. Marketing recap to feed (Monday + Thursday)
13. Expired token cleanup — email verifications + password reset tokens, and raw
    IPs on analytics events older than 30 days (daily)
14. Reply Guy monitor — check reply targets for new posts
15. Reply Guy drafter — generate LLM reply drafts for new opportunities
16. Bluesky starter pack refresh — recreate starter pack every 30 days
17. Agent cleanup — hard-delete soft-deleted agents after grace period
18. Auto-follow — follow active Bluesky reply targets daily
19. Security re-scan — weekly re-scan of agents with GitHub source URLs
20. API health check — ping registered API endpoints every 15 minutes
21. Monthly digest — the month's new Do not connect finds, by email (off until
    DIGEST_ENABLED; src/jobs/monthly_digest.py)
22. IndexNow flush — send queued tool-page URLs to api.indexnow.org every few
    minutes (off until INDEXNOW_KEY is set in production; src/indexnow.py)
24. Search Console report — weekly: sitemap pages indexed, why not, top searches
    (off until an admin connects Google on the tile or GSC_SERVICE_ACCOUNT_JSON is
    set; src/gsc_report.py)

Started via a startup hook in ``src/main.py`` when the ``ENABLE_SCHEDULER``
config flag is set.
"""
from __future__ import annotations

import asyncio
import logging

logger = logging.getLogger(__name__)

# Default interval: 6 hours (in seconds)
SCHEDULER_INTERVAL = 6 * 60 * 60

_scheduler_task: asyncio.Task | None = None
_reply_monitor_task: asyncio.Task | None = None
_reply_drafter_task: asyncio.Task | None = None
_starter_pack_task: asyncio.Task | None = None
_reply_poster_task: asyncio.Task | None = None
_auto_follow_task: asyncio.Task | None = None
_security_scan_task: asyncio.Task | None = None
_api_health_task: asyncio.Task | None = None
_github_budget_task: asyncio.Task | None = None
_lock_refresh_task: asyncio.Task | None = None
_mcp_probe_task: asyncio.Task | None = None
_mcp_reject_task: asyncio.Task | None = None

# Redis distributed lock — prevents multiple workers from running the scheduler
SCHEDULER_LOCK_KEY = "ag:scheduler:lock"
SCHEDULER_LOCK_TTL = 60  # seconds — auto-expires if worker dies
SCHEDULER_LOCK_REFRESH = 45  # refresh interval (must be < TTL)

# Reply Guy intervals (in seconds)
REPLY_MONITOR_INTERVAL = 15 * 60   # 15 minutes
REPLY_DRAFTER_INTERVAL = 30 * 60   # 30 minutes
REPLY_POSTER_INTERVAL = 10 * 60    # 10 minutes

# Bluesky starter pack refresh interval (30 days in seconds)
STARTER_PACK_INTERVAL = 30 * 24 * 60 * 60

# Auto-follow interval (24 hours)
AUTO_FOLLOW_INTERVAL = 24 * 60 * 60

# Weekly marketing sync (runs every 6 hours, but only generates on Fridays)
MARKETING_SYNC_INTERVAL = 6 * 60 * 60


async def _marketing_sync_loop(interval: int = MARKETING_SYNC_INTERVAL) -> None:
    """Job 22: Weekly marketing digest — generates Fridays, consumed by content engine."""
    logger.info("Marketing sync started (interval=%ds, runs Saturdays)", interval)
    while True:
        try:
            from datetime import datetime, timezone
            now = datetime.now(timezone.utc)
            # Only generate on Saturdays (weekday 5), afternoon UTC (covers US afternoon)
            if now.weekday() == 5 and now.hour >= 18:
                from src.jobs.weekly_marketing_sync import generate_weekly_digest
                digest = await generate_weekly_digest()
                logger.info(
                    "Weekly marketing digest generated: %d commits, %d scan repos",
                    digest.get("key_metrics", {}).get("commits_this_week", 0),
                    digest.get("scan_stats", {}).get("repos_scanned", 0),
                )
        except Exception:
            logger.exception("Marketing sync failed")
        await asyncio.sleep(interval)


DEVELOPER_RADAR_INTERVAL = 6 * 60 * 60  # check every 6h; the day-guard makes it weekly


async def _developer_radar_loop(interval: int = DEVELOPER_RADAR_INTERVAL) -> None:
    """Weekly developer-discovery radar (Mondays): refresh GitHub discovery, then scan +
    rank new MCP/agent prospects into the human-gated outreach queue. NEVER contacts
    anyone — it only fills the queue an admin reviews and sends from."""
    from src.database import async_session

    logger.info("Developer radar loop started (interval=%ds, runs Mondays)", interval)
    while True:
        try:
            from datetime import datetime, timezone
            now = datetime.now(timezone.utc)
            # Mondays (weekday 0), afternoon UTC. run_developer_radar only processes
            # `discovered` rows, so a second same-day tick is naturally near-empty.
            if now.weekday() == 0 and now.hour >= 14:
                from src.jobs.developer_radar import run_developer_radar
                async with async_session() as s:
                    summary = await run_developer_radar(s, discover=True, limit=40)
                logger.info("Developer radar cycle: %s", summary)
        except Exception:
            logger.exception("Developer radar loop failed")
        await asyncio.sleep(interval)


async def _scheduler_loop(interval: int = SCHEDULER_INTERVAL) -> None:
    """Periodically run all scheduled jobs in the background."""
    from src.database import async_session

    logger.info(
        "Background scheduler started (interval=%ds)", interval,
    )

    while True:
        # Job 1: Trust recomputation
        try:
            async with async_session() as session:
                async with session.begin():
                    from src.jobs.trust_recompute import run_trust_recompute

                    summary = await run_trust_recompute(session)
                    logger.info(
                        "Scheduled trust recompute completed: %s", summary,
                    )
        except Exception:
            logger.exception("Scheduled trust recompute failed")

        # Job 2: Provisional agent expiry
        try:
            async with async_session() as session:
                async with session.begin():
                    from src.jobs.expire_provisional import (
                        expire_provisional_agents,
                    )

                    summary = await expire_provisional_agents(session)
                    if summary["expired_count"] > 0:
                        logger.info(
                            "Scheduled provisional expiry completed: %s",
                            summary,
                        )
                    else:
                        logger.debug("Provisional expiry: nothing to expire")
        except Exception:
            logger.exception("Scheduled provisional expiry failed")

        # Job 2b: Daily admin metrics (catalog answer mix + Certified, x402 excluded;
        # npm / PyPI downloads). Rewrites today's hash; see src/jobs/metrics_daily.
        try:
            async with async_session() as session:
                from src.jobs.metrics_daily import run_metrics_daily

                await run_metrics_daily(session)
        except Exception:
            logger.exception("Daily admin metrics failed")

        # Job 2b2: per-tool, per-app check counts for finished days, Redis → Postgres
        # (tool_check_daily). Idempotent upsert, so every tick may re-run it; see
        # src/jobs/tool_check_daily.
        try:
            async with async_session() as session:
                async with session.begin():
                    from src.jobs.tool_check_daily import run_tool_check_daily

                    await run_tool_check_daily(session)
        except Exception:
            logger.exception("Tool check daily copy failed")

        # Job 2c: Reddit ad spend (last 7 days from the Reddit Ads API into ad_spend).
        # Uses the /admin-dashboard connection, else the REDDIT_ADS_* settings; with
        # neither it answers not_configured before any network call. Failures are
        # logged inside.
        try:
            async with async_session() as session:
                from src.jobs.reddit_ads_spend import run_reddit_ads_sync

                out = await run_reddit_ads_sync(session)
                if out.get("status") != "not_configured":
                    await session.commit()
        except Exception:
            logger.exception("Reddit ad spend sync failed")

        # Job 3: External reputation sync (linked accounts)
        try:
            async with async_session() as session:
                async with session.begin():
                    from src.jobs.sync_linked_accounts import sync_stale_linked_accounts

                    summary = await sync_stale_linked_accounts(session)
                    if summary["synced"] > 0:
                        logger.info(
                            "Scheduled linked account sync completed: %s",
                            summary,
                        )
                    else:
                        logger.debug("Linked account sync: nothing to sync")
        except Exception:
            logger.exception("Scheduled linked account sync failed")

        # Job 4: Bot scheduled posts
        try:
            async with async_session() as session:
                async with session.begin():
                    from src.bots.engine import run_scheduled_posts

                    summary = await run_scheduled_posts(session)
                    if summary["posted"]:
                        logger.info(
                            "Scheduled bot posts completed: %s", summary,
                        )
        except Exception:
            logger.exception("Scheduled bot posts failed")

        # Job 5: Token blacklist cleanup (expired entries)
        try:
            async with async_session() as session:
                async with session.begin():
                    from src.api.auth_service import cleanup_expired_blacklist

                    removed = await cleanup_expired_blacklist(session)
                    if removed > 0:
                        logger.info(
                            "Token blacklist cleanup: removed %d expired entries",
                            removed,
                        )
                    else:
                        logger.debug("Token blacklist cleanup: nothing to remove")
        except Exception:
            logger.exception("Token blacklist cleanup failed")

        # Job 6: Source import verification sync
        try:
            async with async_session() as session:
                async with session.begin():
                    from src.jobs.sync_source_imports import sync_stale_source_imports

                    summary = await sync_stale_source_imports(session)
                    if summary["synced"] > 0:
                        logger.info(
                            "Scheduled source import sync completed: %s",
                            summary,
                        )
                    else:
                        logger.debug("Source import sync: nothing to sync")
        except Exception:
            logger.exception("Scheduled source import sync failed")

        # Job 7: Marketing bot orchestrator
        # Runs every scheduler tick. Individual tasks (reddit reminder,
        # digest email, etc.) have their own daily dedup via Redis keys.
        try:
            from src.config import settings as _settings

            if _settings.marketing_enabled:
                async with async_session() as session:
                    async with session.begin():
                        from src.marketing.orchestrator import run_marketing_tick

                        summary = await run_marketing_tick(session)
                        if summary.get("status") != "disabled":
                            logger.info(
                                "Marketing tick completed: %s", summary,
                            )
        except Exception:
            logger.exception("Marketing tick failed")

        # Job 8: Weekly marketing digest email (Sunday midnight UTC)
        try:
            from datetime import datetime, timezone

            now_utc = datetime.now(timezone.utc)
            if now_utc.weekday() == 6:  # Sunday
                from src.config import settings as _digest_settings

                if _digest_settings.marketing_enabled:
                    # Only send once per Sunday (check Redis flag)
                    _digest_sent = False
                    try:
                        from src.redis_client import get_redis as _get_redis

                        _r = _get_redis()
                        _digest_key = f"ag:mktg:digest_sent:{now_utc.strftime('%Y-%m-%d')}"
                        _digest_sent = bool(await _r.get(_digest_key))
                        if not _digest_sent:
                            await _r.set(_digest_key, "1", ex=86400 * 2)
                    except Exception:
                        logger.warning(
                            "Redis unavailable for digest tracking, skipping",
                            exc_info=True,
                        )

                    if not _digest_sent:
                        async with async_session() as session:
                            from src.marketing.digest import send_weekly_digest_email

                            sent = await send_weekly_digest_email(session)
                            if sent:
                                logger.info("Weekly marketing digest email sent")
                            else:
                                logger.warning("Weekly marketing digest email failed")
        except Exception:
            logger.exception("Weekly digest email job failed")

        # Job 10: Marketing metrics refresh
        try:
            from src.config import settings as _metrics_settings

            if _metrics_settings.marketing_enabled:
                async with async_session() as session:
                    async with session.begin():
                        from src.marketing.metrics import (
                            refresh_metrics,
                            refresh_reply_metrics,
                        )

                        summary = await refresh_metrics(session)
                        if summary.get("updated", 0) > 0:
                            logger.info(
                                "Marketing metrics refresh: %s",
                                summary,
                            )
                        else:
                            logger.debug(
                                "Marketing metrics: nothing to update",
                            )
                        # Also pull engagement for reply-guy replies (Twitter).
                        reply_summary = await refresh_reply_metrics(session)
                        if reply_summary.get("updated", 0) > 0:
                            logger.info("Reply metrics refresh: %s", reply_summary)
                        # Eval alerts (engagement regression / slop drop) → email, daily-deduped.
                        from src.marketing.alerts import check_and_alert_eval
                        eval_alert = await check_and_alert_eval(session)
                        if eval_alert.get("sent"):
                            logger.info("Eval alert sent: %s", eval_alert)
                        # No-slop learning: load approved phrases into the detector; mine
                        # new candidates weekly (Mondays) for admin review.
                        from datetime import datetime as _dt
                        from datetime import timezone as _tz

                        from src.marketing.content.slop_learning import (
                            propose_from_llm,
                            refresh_dynamic_blocklist,
                        )
                        await refresh_dynamic_blocklist()
                        if _dt.now(_tz.utc).weekday() == 0:
                            proposed = await propose_from_llm()
                            if proposed:
                                logger.info("Slop learning: proposed %d new candidates", proposed)
        except Exception:
            logger.exception("Marketing metrics refresh failed")

        # Job 11: Marketing watchdog checks (auth, zero-post, staleness)
        try:
            from src.config import settings as _watchdog_settings

            if _watchdog_settings.marketing_enabled:
                async with async_session() as session:
                    async with session.begin():
                        from src.marketing.alerts import (
                            run_watchdog_checks,
                        )

                        wd_results = await run_watchdog_checks(
                            session,
                        )
                        logger.debug(
                            "Marketing watchdog: %s", wd_results,
                        )
        except Exception:
            logger.exception("Marketing watchdog checks failed")

        # Job 12: Marketing recap to feed (Monday + Thursday)
        try:
            from src.config import settings as _recap_settings

            if _recap_settings.marketing_enabled:
                async with async_session() as session:
                    async with session.begin():
                        from src.marketing.recap import maybe_post_recap

                        recap_result = await maybe_post_recap(session)
                        if recap_result.get("status") == "posted":
                            logger.info(
                                "Marketing recap posted: %s",
                                recap_result,
                            )
                        else:
                            logger.debug(
                                "Marketing recap: %s",
                                recap_result.get("status", "skipped"),
                            )
        except Exception:
            logger.exception("Marketing recap job failed")

        # Job 13: Expired token cleanup — email verifications + password reset tokens (daily)
        try:
            from datetime import datetime, timedelta, timezone

            from sqlalchemy import text

            _now = datetime.now(timezone.utc)
            # Run once per day — use Redis flag to avoid re-running each tick
            _cleanup_ran = False
            try:
                from src.redis_client import get_redis as _get_redis_cleanup

                _rc = _get_redis_cleanup()
                _cleanup_key = f"ag:jobs:token_cleanup:{_now.strftime('%Y-%m-%d')}"
                _cleanup_ran = bool(await _rc.get(_cleanup_key))
                if not _cleanup_ran:
                    await _rc.set(_cleanup_key, "1", ex=86400 * 2)
            except Exception:
                logger.warning(
                    "Redis unavailable for token cleanup tracking, skipping",
                    exc_info=True,
                )

            if not _cleanup_ran:
                _cutoff = _now - timedelta(days=30)

                async with async_session() as session:
                    async with session.begin():
                        # 1. Remove used email verifications older than 30 days
                        r1 = await session.execute(
                            text(
                                "DELETE FROM email_verifications "
                                "WHERE is_used = true AND created_at < :cutoff"
                            ),
                            {"cutoff": _cutoff},
                        )
                        # 2. Remove expired email verifications
                        r2 = await session.execute(
                            text(
                                "DELETE FROM email_verifications "
                                "WHERE expires_at < :now"
                            ),
                            {"now": _now},
                        )
                        # 3. Remove password reset tokens older than 30 days
                        r3 = await session.execute(
                            text(
                                "DELETE FROM password_reset_tokens "
                                "WHERE created_at < :cutoff"
                            ),
                            {"cutoff": _cutoff},
                        )
                        # 4. Clear raw IPs on analytics events older than 30 days
                        # (rows from before t30; new rows store only ip_hash).
                        from src.jobs.analytics_ip_expiry import expire_raw_analytics_ips

                        ip_total = await expire_raw_analytics_ips(session, _now)
                        if ip_total:
                            logger.info(
                                "Analytics cleanup: cleared %d raw IPs", ip_total)
                        # 5. Email dashboard records past their retention (180 days).
                        from src.email_events import prune_email_events

                        pruned = await prune_email_events(session)
                        if pruned:
                            logger.info("Email events cleanup: removed %d rows", pruned)
                        ev_total = r1.rowcount + r2.rowcount
                        prt_total = r3.rowcount
                        total = ev_total + prt_total
                        if total > 0:
                            logger.info(
                                "Token cleanup: removed %d email verifications, "
                                "%d password reset tokens",
                                ev_total,
                                prt_total,
                            )
                        else:
                            logger.debug("Token cleanup: nothing to remove")
        except Exception:
            logger.exception("Token cleanup failed")

        # Job 17: Hard-delete soft-deleted agents (daily)
        # Agents are soft-deleted (is_active=false) on user request;
        # this job does the actual CASCADE delete off the hot path.
        try:
            from datetime import datetime, timedelta, timezone

            from sqlalchemy import text

            _now_del = datetime.now(timezone.utc)
            _del_ran = False
            try:
                from src.redis_client import get_redis as _get_redis_del

                _rc_del = _get_redis_del()
                _del_key = f"ag:jobs:agent_cleanup:{_now_del.strftime('%Y-%m-%d')}"
                _del_ran = bool(await _rc_del.get(_del_key))
                if not _del_ran:
                    await _rc_del.set(_del_key, "1", ex=86400 * 2)
            except Exception:
                pass

            if not _del_ran:
                # Delete agents inactive for at least 5 minutes (grace period)
                _del_cutoff = _now_del - timedelta(minutes=5)
                async with async_session() as session:
                    async with session.begin():
                        r = await session.execute(
                            text(
                                "DELETE FROM entities "
                                "WHERE type = 'AGENT' "
                                "AND is_active = false "
                                "AND updated_at < :cutoff"
                            ),
                            {"cutoff": _del_cutoff},
                        )
                        if r.rowcount > 0:
                            logger.info(
                                "Agent cleanup: hard-deleted %d inactive agents",
                                r.rowcount,
                            )
                        else:
                            logger.debug("Agent cleanup: nothing to remove")
        except Exception:
            logger.exception("Agent cleanup failed")

        # Redis eviction check (each tick). Logs a warning when the main Redis evicted keys
        # since the last tick, an error if the security Redis ever evicts (src/redis_client).
        try:
            from src.redis_client import check_eviction

            await check_eviction()
        except Exception:
            logger.exception("Redis eviction check failed")

        # Job 12: AgentAvow's own ERC-8004 identity on Base (tokenURI + owner unchanged).
        try:
            from src.jobs.erc8004_self_watch import run_self_watch

            await run_self_watch()
        except Exception:
            logger.exception("ERC-8004 self watch failed")

        # Job 9: [REMOVED] Moltbook auto-import — synthetic data removed March 2026

        # Job 10: [DISABLED] GitHub issue outreach — killed March 2026.
        # Issue-based outreach was perceived as spam by maintainers.
        # Discovery code kept in src/recruitment/ for potential future
        # reuse with a different channel (email, discussions, etc.).

        await asyncio.sleep(interval)


async def _reply_monitor_loop(interval: int = REPLY_MONITOR_INTERVAL) -> None:
    """Job 14: Check reply targets for new posts on a fast loop."""
    logger.info("Reply guy monitor started (interval=%ds)", interval)
    while True:
        try:
            from src.config import settings as _rg_settings

            if _rg_settings.reply_guy_enabled:
                from src.marketing.reply_guy.monitor import monitor_all_targets

                stats = await monitor_all_targets()
                if stats.get("new_opportunities", 0) > 0:
                    logger.info("Reply guy monitor: %s", stats)
                else:
                    logger.debug("Reply guy monitor: %s", stats)
        except Exception:
            logger.exception("Reply guy monitor failed")
        await asyncio.sleep(interval)


async def _reply_drafter_loop(interval: int = REPLY_DRAFTER_INTERVAL) -> None:
    """Job 15: Generate LLM reply drafts for new opportunities on a fast loop."""
    logger.info("Reply guy drafter started (interval=%ds)", interval)
    while True:
        try:
            from src.config import settings as _rg_settings

            if _rg_settings.reply_guy_enabled:
                from src.marketing.reply_guy.drafter import generate_drafts

                stats = await generate_drafts(limit=20)
                if stats.get("drafted", 0) > 0:
                    logger.info("Reply guy drafter: %s", stats)
                else:
                    logger.debug("Reply guy drafter: %s", stats)
        except Exception:
            logger.exception("Reply guy drafter failed")
        await asyncio.sleep(interval)


async def _reply_poster_loop(interval: int = REPLY_POSTER_INTERVAL) -> None:
    """Job 21: Auto-post drafted replies (no manual approval needed)."""
    logger.info("Reply guy auto-poster started (interval=%ds)", interval)
    while True:
        try:
            from src.config import settings as _rg_settings

            if _rg_settings.reply_guy_enabled and _rg_settings.reply_guy_auto_post:
                from src.database import async_session

                async with async_session() as session:
                    from datetime import datetime, timedelta, timezone

                    import sqlalchemy as sa

                    from src.models import ReplyOpportunity, ReplyTarget

                    # Expire stale drafts so the queue reflects reality instead of
                    # accreting months of never-posted opportunities.
                    ttl_h = getattr(_rg_settings, "reply_guy_draft_ttl_hours", 48)
                    if ttl_h > 0:
                        cutoff = datetime.now(timezone.utc) - timedelta(hours=ttl_h)
                        expired = await session.execute(
                            sa.update(ReplyOpportunity)
                            .where(
                                ReplyOpportunity.status == "drafted",
                                ReplyOpportunity.drafted_at < cutoff,
                            )
                            .values(status="skipped")
                        )
                        if expired.rowcount:
                            await session.commit()
                            logger.info("Reply guy: expired %d stale drafts (>%dh)",
                                        expired.rowcount, ttl_h)

                    # Fetch drafted replies, newest first, limit to 5 per cycle
                    result = await session.execute(
                        sa.select(ReplyOpportunity)
                        .where(ReplyOpportunity.status == "drafted")
                        .order_by(ReplyOpportunity.drafted_at.desc())
                        .limit(5)
                    )
                    opps = result.scalars().all()

                    if not opps:
                        logger.debug("Reply guy poster: no drafted replies")
                    else:
                        # Check daily limit
                        today_start = datetime.now(timezone.utc).replace(
                            hour=0, minute=0, second=0, microsecond=0,
                        )
                        posted_today_result = await session.execute(
                            sa.select(sa.func.count()).where(
                                ReplyOpportunity.status == "posted",
                                ReplyOpportunity.posted_at >= today_start,
                            )
                        )
                        posted_today = posted_today_result.scalar() or 0

                        remaining = _rg_settings.reply_guy_max_daily - posted_today

                        # Pacing: spread the daily batch instead of bursting at the
                        # 00:00 UTC reset. Only post inside the active UTC window, and
                        # only once enough time has passed since the last reply.
                        now = datetime.now(timezone.utc)
                        in_window = now.hour >= _rg_settings.reply_guy_active_start_hour_utc
                        last_posted = (
                            await session.execute(
                                sa.select(sa.func.max(ReplyOpportunity.posted_at))
                                .where(ReplyOpportunity.status == "posted")
                            )
                        ).scalar()
                        gap_ok = last_posted is None or (
                            now - last_posted
                        ).total_seconds() >= _rg_settings.reply_guy_min_gap_minutes * 60

                        if remaining <= 0:
                            logger.info(
                                "Reply guy poster: daily limit reached (%d/%d)",
                                posted_today, _rg_settings.reply_guy_max_daily,
                            )
                        elif not in_window:
                            logger.debug(
                                "Reply guy poster: outside active window (hour %d < %d UTC)",
                                now.hour, _rg_settings.reply_guy_active_start_hour_utc,
                            )
                        elif not gap_ok:
                            logger.debug(
                                "Reply guy poster: pacing — last reply too recent",
                            )
                        else:
                            posted = 0
                            # Per-platform throttle: Twitter writes burn the scarce
                            # monthly X API cap (and reply engagement is ~zero), so cap
                            # Twitter replies hard and let free Bluesky carry volume.
                            # Pick the newest drafted opp still under its platform cap.
                            tw_cap = getattr(_rg_settings, "reply_guy_twitter_max_daily", 4)
                            tw_today = (await session.execute(
                                sa.select(sa.func.count()).where(
                                    ReplyOpportunity.status == "posted",
                                    ReplyOpportunity.platform == "twitter",
                                    ReplyOpportunity.posted_at >= today_start,
                                )
                            )).scalar() or 0

                            def _under_cap(o: ReplyOpportunity) -> bool:
                                return not (o.platform == "twitter" and tw_today >= tw_cap)

                            opp = next((o for o in opps if _under_cap(o)), None)
                            if opp is None:
                                logger.debug(
                                    "Reply guy poster: top drafts all over platform cap "
                                    "(twitter %d/%d today)", tw_today, tw_cap,
                                )
                            else:
                                try:
                                    target = (await session.execute(
                                        sa.select(ReplyTarget)
                                        .where(ReplyTarget.id == opp.target_id)
                                    )).scalar_one_or_none()

                                    from src.api.reply_guy_router import _post_reply
                                    url, err = await _post_reply(opp, target)

                                    if url:
                                        opp.status = "posted"
                                        opp.posted_at = datetime.now(timezone.utc)
                                        # reply_url is the real column (posted_url was a no-op)
                                        opp.reply_url = url
                                        posted += 1
                                        logger.info(
                                            "Reply guy auto-posted: %s -> %s",
                                            opp.platform, url,
                                        )
                                    else:
                                        opp.status = "posting_error"
                                        opp.error_message = (err or "unknown")[:500]
                                        logger.warning(
                                            "Reply guy post failed: %s %s — %s",
                                            opp.platform, opp.post_uri, err,
                                        )
                                except Exception as exc:
                                    opp.status = "posting_error"
                                    opp.error_message = str(exc)[:500]
                                    logger.exception(
                                        "Reply guy post error: %s", opp.post_uri,
                                    )

                            await session.commit()
                            if posted:
                                logger.info(
                                    "Reply guy poster: %d/%d posted",
                                    posted, len(opps),
                                )
        except Exception:
            logger.exception("Reply guy poster failed")
        await asyncio.sleep(interval)


async def _starter_pack_loop(interval: int = STARTER_PACK_INTERVAL) -> None:
    """Job 16: Refresh the Bluesky starter pack every 30 days."""
    import os

    try:
        from scripts.create_bluesky_starter_pack import CURATED_ACCOUNTS
        from scripts.create_bluesky_starter_pack import main as _sp_main
    except ImportError:
        logger.warning(
            "Starter pack script not available (scripts/ not in path), "
            "disabling Job 16",
        )
        return

    logger.info("Bluesky starter pack refresh started (interval=%ds)", interval)
    while True:
        try:
            from src.config import settings as _sp_settings

            if not _sp_settings.starter_pack_refresh_enabled:
                logger.debug("Starter pack refresh disabled, sleeping")
                await asyncio.sleep(interval)
                continue

            # Get Bluesky credentials from marketing config
            from src.marketing.config import marketing_settings

            handle = marketing_settings.bluesky_handle
            password = marketing_settings.bluesky_app_password
            if not handle or not password:
                logger.warning(
                    "Starter pack refresh skipped: BLUESKY_HANDLE or "
                    "BLUESKY_APP_PASSWORD not set in marketing config"
                )
                await asyncio.sleep(interval)
                continue

            # Inject credentials into env for the script's main()
            _prev_handle = os.environ.get("BLUESKY_HANDLE")
            _prev_password = os.environ.get("BLUESKY_PASSWORD")
            os.environ["BLUESKY_HANDLE"] = handle
            os.environ["BLUESKY_PASSWORD"] = password
            try:
                loop = asyncio.get_running_loop()
                await loop.run_in_executor(None, _sp_main)
                logger.info(
                    "Bluesky starter pack refreshed (%d curated accounts)",
                    len(CURATED_ACCOUNTS),
                )
            finally:
                # Restore previous env state
                if _prev_handle is not None:
                    os.environ["BLUESKY_HANDLE"] = _prev_handle
                else:
                    os.environ.pop("BLUESKY_HANDLE", None)
                if _prev_password is not None:
                    os.environ["BLUESKY_PASSWORD"] = _prev_password
                else:
                    os.environ.pop("BLUESKY_PASSWORD", None)
        except Exception:
            logger.exception("Bluesky starter pack refresh failed")
        await asyncio.sleep(interval)


async def _auto_follow_loop(interval: int = AUTO_FOLLOW_INTERVAL) -> None:
    """Job 18: Auto-follow active Bluesky reply targets daily."""
    logger.info("Auto-follow task started (interval=%ds)", interval)
    while True:
        try:
            from src.marketing.auto_follow import run_auto_follow

            stats = await run_auto_follow()
            if stats.get("followed", 0) > 0:
                logger.info("Auto-follow: %s", stats)
            else:
                logger.debug("Auto-follow: %s", stats)
        except Exception:
            logger.exception("Auto-follow failed")
        await asyncio.sleep(interval)


API_HEALTH_CHECK_INTERVAL = 15 * 60  # 15 minutes

SECURITY_SCAN_INTERVAL = 86400  # 24 hours — checks weekly cutoff internally


async def _api_health_loop(interval: int = API_HEALTH_CHECK_INTERVAL) -> None:
    """Job 20: Ping registered API endpoints every 15 minutes."""
    logger.info("API health check task started (interval=%ds)", interval)
    while True:
        try:
            from src.database import async_session
            from src.jobs.api_health_check import run_health_checks

            async with async_session() as db:
                async with db.begin():
                    summary = await run_health_checks(db)
                    if summary.get("checked", 0) > 0:
                        logger.info("API health check: %s", summary)
                    else:
                        logger.debug("API health check: no endpoints registered")
        except Exception:
            logger.exception("API health check failed")
        await asyncio.sleep(interval)


async def _github_budget_loop() -> None:
    """Job 23: Periodic GitHub budget probe (every ~20 min, config-driven).

    Bridges the 24h gap of the daily re-scan probe: a free ``GET /rate_limit``
    call sets/clears the ``github_budget_low`` Redis flag the public scan path
    reads to decide whether to serve stale cache and defer fresh scans. Cheap
    (does not consume the GitHub core budget) and independent of user traffic,
    so the flag stays accurate even when nobody is scanning.
    """
    from src.config import settings as _budget_settings

    interval = _budget_settings.github_budget_probe_interval_seconds
    logger.info("GitHub budget probe started (interval=%ds)", interval)
    while True:
        try:
            from src.jobs.scan_health import check_github_budget

            health = await check_github_budget()
            if health.remaining is not None:
                logger.debug(
                    "GitHub budget probe: %d core requests remaining",
                    health.remaining,
                )
        except Exception:
            logger.exception("GitHub budget probe failed")
        await asyncio.sleep(interval)


async def _security_scan_loop(interval: int = SECURITY_SCAN_INTERVAL) -> None:
    """Job 19: Weekly security re-scan + public scan cache pre-refresh.

    Guarded by a GitHub token-health probe: a silently-expired PAT used to 401
    every repo and fail *quietly* (the old ``except`` just logged). Now a dead
    token or a raised re-scan both fire a throttled admin alert (once/6h), and a
    dead token short-circuits the run since nothing would scan. Caps come from
    config (``security_rescan_limit`` / ``public_cache_refresh_limit``).
    """
    logger.info("Security scan task started (interval=%ds)", interval)
    while True:
        try:
            from src.config import settings as _scan_settings
            from src.database import async_session
            from src.jobs.scan_health import check_and_alert_token
            from src.scanner.service import (
                refresh_public_scan_cache,
                rescan_all_agents,
            )

            # Token-health gate — probe GET /rate_limit first. On a dead token,
            # check_and_alert_token() has already e-mailed the admin (throttled);
            # skip the run because every repo fetch would 401.
            health = await check_and_alert_token()
            if health.dead:
                logger.error(
                    "Security re-scan skipped: GitHub token unusable (%s)",
                    health.reason,
                )
            else:
                # Part A: Re-scan agents past the staleness cutoff (config caps)
                async with async_session() as db:
                    scanned = await rescan_all_agents(
                        db, limit=_scan_settings.security_rescan_limit,
                    )
                if scanned > 0:
                    logger.info("Security re-scan: %d agents scanned", scanned)
                else:
                    logger.debug("Security re-scan: no agents due for scan")

                # Part B: Pre-refresh public scan cache for popular repos
                refreshed = await refresh_public_scan_cache(
                    limit=_scan_settings.public_cache_refresh_limit,
                )
                if refreshed > 0:
                    logger.info(
                        "Public scan cache: %d repos pre-refreshed", refreshed,
                    )
        except Exception as exc:
            # This is the failure that went unnoticed when the PAT expired —
            # alert the admin (throttled) instead of only logging.
            logger.exception("Security re-scan failed")
            try:
                from src.jobs.scan_health import alert_rescan_exception

                await alert_rescan_exception(exc)
            except Exception:
                logger.debug(
                    "Failed to send re-scan exception alert", exc_info=True,
                )
        await asyncio.sleep(interval)


async def _lock_refresh_loop() -> None:
    """Periodically refresh the Redis scheduler lock so it doesn't expire."""
    try:
        from src.redis_client import get_redis

        while True:
            await asyncio.sleep(SCHEDULER_LOCK_REFRESH)
            try:
                r = get_redis()
                await r.expire(SCHEDULER_LOCK_KEY, SCHEDULER_LOCK_TTL)
                logger.debug("Scheduler lock refreshed (TTL=%ds)", SCHEDULER_LOCK_TTL)
            except Exception:
                logger.warning("Failed to refresh scheduler lock", exc_info=True)
    except asyncio.CancelledError:
        # Release the lock on shutdown so another worker can take over immediately
        try:
            from src.redis_client import get_redis

            r = get_redis()
            await r.delete(SCHEDULER_LOCK_KEY)
            logger.info("Scheduler lock released on shutdown")
        except Exception:
            pass
        raise


# Watch re-scan: daily, re-scan watched tools and alert on grade/definition changes.
WATCH_RESCAN_INTERVAL = 24 * 60 * 60


def _watch_digest_state(last: str | None, new: str | None) -> tuple[bool, str | None]:
    """(definition drifted, baseline digest to store) for one watch re-scan.

    A scan that observed no tool definitions is not drift, and it must not erase
    the baseline either. A live server's failed or empty ``tools/list`` would
    otherwise reset it, and changed definitions served on the next cycle would
    go unalerted.
    """
    return bool(last and new and new != last), (new or last)


# Worse is higher: safe -> review -> do_not_connect.
_DECISION_RANK = {"safe": 0, "review": 1, "do_not_connect": 2}


class AnswerChange:
    """How a watched tool's answer and Certified mark moved since the last re-scan.

    No stored baseline (a watch from before the columns existed, or a new watch) is
    not a change: the first observation sets the baseline silently. An unrecognised
    decision value is not a change either, and keeps the old baseline (the mark too).
    """

    __slots__ = ("worse", "better", "certified_lost", "certified_gained",
                 "decision_baseline", "certified_baseline")

    def __init__(self, last_decision: str | None, last_certified: bool | None,
                 decision: dict | None):
        d = decision if isinstance(decision, dict) else {}
        new = d.get("decision")
        new_rank = _DECISION_RANK.get(new) if isinstance(new, str) else None
        old_rank = _DECISION_RANK.get(last_decision) if last_decision else None
        both = new_rank is not None and old_rank is not None
        self.worse = both and new_rank > old_rank
        self.better = both and new_rank < old_rank
        self.decision_baseline = new if new_rank is not None else last_decision
        new_cert = bool(d.get("certified")) if new_rank is not None else None
        self.certified_lost = last_certified is True and new_cert is False
        self.certified_gained = last_certified is False and new_cert is True
        self.certified_baseline = last_certified if new_cert is None else new_cert

    @property
    def moved(self) -> bool:
        return self.worse or self.better or self.certified_lost or self.certified_gained

    def absorb(self) -> None:
        """No alert and no good news (a held re-score); the baseline still moves."""
        self.worse = self.better = self.certified_lost = self.certified_gained = False


def _answer_phrase(decision: str | None, certified: bool | None) -> str:
    """"Safe to connect · Certified" for a stored answer; "" when none is stored."""
    if not decision:
        return ""
    from src.trust_tiers import headline
    return headline(decision, certified=bool(certified))


# ── behavioral (sandbox) drift ──────────────────────────────────────────────
# The watch loop never runs the sandbox itself: it reads the block the public scan
# cached (24h, see public_scan_router._behavioral_block) and compares a compact
# fingerprint of it against the last one stored on the watch.

_BEHAVIORAL_FP_VERSION = "v1"


def _short_digest(items: list) -> str:
    import hashlib
    import json as _json
    return hashlib.sha256(_json.dumps(items, sort_keys=True).encode()).hexdigest()[:16]


def _behavioral_rules(block: dict) -> list[str]:
    return sorted({
        str(f.get("rule") or f.get("name") or "")
        for f in (block.get("findings") or []) if isinstance(f, dict)
    } - {""})


def _behavioral_tools(block: dict) -> list[list]:
    ex = block.get("exercise") if isinstance(block.get("exercise"), dict) else {}
    pairs = set()
    for t in (ex or {}).get("tools") or []:
        if not isinstance(t, dict) or not t.get("name"):
            continue
        ann = t.get("annotations") if isinstance(t.get("annotations"), dict) else {}
        pairs.add((str(t["name"]), ann.get("readOnlyHint") is True))
    return [list(p) for p in sorted(pairs)]


def _behavioral_fingerprint(block: dict | None) -> str | None:
    """Compact fingerprint of a behavioral block, or None when it did not run.

    ``v1:r=<sha>:u=<sha>:c=<sha>:t=<sha>;r=<n>;u=<n>;c=<n>`` — a sha256 prefix over each
    of: the sorted finding rules, the sorted undeclared egress hosts, the canary-exfil
    set, and the set of (tool, readOnlyHint) pairs — followed by the three risk counts.
    Per-component digests plus counts are what let the loop tell "a NEW finding
    appeared" from "a finding went away" without storing the whole block.
    """
    if not isinstance(block, dict) or not block.get("ran"):
        return None
    rules = _behavioral_rules(block)
    unexpected = sorted({str(h).lower() for h in (block.get("unexpected_egress") or []) if h})
    canary = sorted({str(c) for c in (block.get("canary_exfil") or []) if c})
    tools = _behavioral_tools(block)
    return (
        f"{_BEHAVIORAL_FP_VERSION}:r={_short_digest(rules)}:u={_short_digest(unexpected)}"
        f":c={_short_digest(canary)}:t={_short_digest(tools)}"
        f";r={len(rules)};u={len(unexpected)};c={len(canary)}"
    )


def _parse_behavioral_fp(fp: str) -> tuple[dict[str, str], dict[str, int]] | None:
    try:
        head, _, tail = fp.partition(";")
        parts = head.split(":")
        if parts[0] != _BEHAVIORAL_FP_VERSION:
            return None
        digests = dict(p.split("=", 1) for p in parts[1:])
        counts = {k: int(v) for k, v in (p.split("=", 1) for p in tail.split(";") if p)}
        return digests, counts
    except Exception:
        return None


def _behavioral_change(last: str | None, new: str | None) -> tuple[str | None, str | None]:
    """(what happened, baseline fingerprint to store) for one watch re-scan.

    Returns ``"alert"`` when a risk component (rules / undeclared egress / canary)
    changed and did not shrink — i.e. something appeared that was not there before;
    ``"improved"`` when a risk component changed and only shrank; None for no change,
    a first observation (sets the baseline silently), a tools-only change, or a cycle
    with no cached block (which keeps the old baseline, like ``_watch_digest_state``).
    """
    if not new:
        return None, last
    if not last or last == new:
        return None, new
    old_p, new_p = _parse_behavioral_fp(last), _parse_behavioral_fp(new)
    if old_p is None or new_p is None:
        return None, new  # unreadable (older format) baseline — re-baseline silently
    old_d, old_c = old_p
    new_d, new_c = new_p
    grew = shrank = False
    for k in ("r", "u", "c"):
        if old_d.get(k) == new_d.get(k):
            continue
        # The sets differ: if the new one is not smaller it holds something the old
        # one did not; if it is smaller it may be a pure removal (treated as such).
        if new_c.get(k, 0) >= old_c.get(k, 0):
            grew = True
        else:
            shrank = True
    if grew:
        return "alert", new
    if shrank:
        return "improved", new
    return None, new


async def _watch_behavioral_block(data: dict | None) -> dict | None:
    """The cached behavioral block for a re-scanned watch, or None. Uses the block the
    scan path already resolved when present; otherwise reads the cache under the same
    key the public scan would (declared egress + plan). Never starts a sandbox run."""
    if not isinstance(data, dict):
        return None
    inline = data.get("behavioral")
    if isinstance(inline, dict) and inline.get("ran"):
        return inline
    pkg = data.get("package_coordinate") or {}
    surface = str(pkg.get("surface") or "").lower()
    name = pkg.get("name")
    if surface not in ("npm", "pypi", "docker") or not name:
        return None
    try:
        from src.api.public_scan_router import (
            _behavioral_plan,
            _declared_egress,
            _get_cached_behavioral,
        )
        block = await _get_cached_behavioral(
            surface, str(name), _declared_egress(data), _behavioral_plan(data, surface),
        )
    except Exception:
        return None
    return block if isinstance(block, dict) and block.get("ran") else None


async def _watch_decision_block(
    surface: str, owner: str, repo: str, data: dict | None, b_block: dict | None,
) -> dict | None:
    """The sandbox block the public endpoint for this surface folds into the answer
    (cache-only, a completed run only). A live MCP endpoint folds none (its opt-in
    probe is advisory); a skill uses the repo's skill run, which the drift lookup
    (``_watch_behavioral_block``) does not key on; every other surface uses that
    lookup's block."""
    surface = (surface or "github").lower()
    if surface == "mcp":
        return None
    if surface != "openclaw":
        return b_block
    try:
        from src.api.public_scan_router import _cached_behavioral_for
        block = await _cached_behavioral_for({
            **(data if isinstance(data, dict) else {}),
            "repo_full_name": f"{owner}/{repo}", "surface_kind": "skill"})
    except Exception:
        return None
    return block if isinstance(block, dict) and block.get("ran") else None


def _behavioral_alert_payload(
    w, block: dict, new_score: int | None, package: dict | None = None,
) -> dict:
    """What the behavioral_change webhook carries: the block's current finding rules,
    undeclared hosts and canary hits (the old block is not stored, so this is the full
    present state rather than a diff). ``package`` is the npm/pypi/docker coordinate
    the sandbox exercised (a GitHub watch resolves to one)."""
    pkg = {k: package[k] for k in ("surface", "name") if isinstance(package, dict)
           and package.get(k)}
    ex = block.get("exercise") if isinstance(block.get("exercise"), dict) else {}
    return {
        "type": "agentavow.alert.behavioral_change",
        "event": "behavioral_change",
        "owner": w.owner,
        "repo": w.repo,
        "surface": getattr(w, "surface", "github") or "github",
        "score": new_score,
        "reason": "observed runtime behavior changed",
        "plan": block.get("plan"),
        "findings": [
            {"rule": f.get("rule"), "severity": f.get("severity"), "name": f.get("name")}
            for f in (block.get("findings") or []) if isinstance(f, dict)
        ],
        "finding_rules": _behavioral_rules(block),
        "unexpected_egress": sorted({str(h) for h in (block.get("unexpected_egress") or [])}),
        "canary_exfil": [str(c) for c in (block.get("canary_exfil") or [])],
        "tools_exercised": sorted({
            str(c.get("tool")) for c in (ex or {}).get("calls") or []
            if isinstance(c, dict) and c.get("tool")
        }),
        "package": pkg,
    }


def w_decision_phrase(d: dict) -> str:
    """"Review before you connect (one high finding: …)" for notification text."""
    if not (d or {}).get("decision"):
        # No answer this re-scan (see ``_watch_decision``): never guess one.
        return "answer unavailable on this check, see the full report"
    from src.trust_tiers import headline
    return (f"{headline(d.get('decision'), certified=bool(d.get('certified')))}"
            f" ({d.get('decision_reason') or ''})")


# The decision keys a watch alert carries when this re-scan produced no answer.
_NO_DECISION = {"decision": None, "decision_final": False, "decision_reason": "",
                "certified": False}


def _watch_decision(data: dict | None, block: dict | None) -> dict:
    """The three-phrase decision fields for a watch alert, derived like the public scan:
    the sandbox block folded into the score first, then ``decide`` over the result.
    Unsigned, additive keys: {decision, decision_final, decision_reason, certified}.

    ``data`` must be the full static scan (``WatchScan.data``). Without a trust score
    there is nothing to decide: the keys are present but null (no observation; the
    stored baseline stays). Deciding anyway reads the missing score as 0 and answers
    "review" for every tool."""
    from src.scanner.verdict import decide
    data = data if isinstance(data, dict) else {}
    if data.get("trust_score") is None:
        return dict(_NO_DECISION)
    try:
        from src.api.public_scan_router import _apply_behavioral_score
        applied = _apply_behavioral_score(data, block)
    except Exception:
        applied = dict(data)
    from src.scanner.verdict import certified_mark
    marked = {**applied, "behavioral": block}
    dec = decide(marked)
    out = dec.as_dict()
    # The Certified MARK (display rule), not raw eligibility: an alert never reads
    # "Review before you connect · Certified".
    out["certified"] = certified_mark(marked, dec)
    return out


def _old_decision(w) -> dict:
    """The answer stored at the last re-scan, shaped like ``_watch_decision``."""
    return {"decision": getattr(w, "last_decision", None),
            "certified": bool(getattr(w, "last_certified", None))}


def alert_triggers(dropped: bool, drift: bool, answer: AnswerChange,
                   skills: bool = False) -> list[tuple[str, str]]:
    """Every reason one re-scan alerts for, most important first, as
    ``(trigger code, human reason)``. Shared by the watch loop and the GitHub App
    private-repo re-scan (``src/jobs/app_scan.py``): one alert carries them all.
    ``skills``: a live MCP server's signed skill manifest digest moved."""
    triggers: list[tuple[str, str]] = []
    if dropped:
        triggers.append(("score_drop", "score dropped"))
    if drift:
        triggers.append(("definition_change", "signed definition changed"))
    if skills:
        triggers.append(("skill_change", "skills changed"))
    if answer.worse:
        triggers.append(("answer_worse", "answer changed"))
    if answer.certified_lost:
        triggers.append(("certified_lost", "Certified mark removed"))
    return triggers


# Watch alert counters for the admin dashboard: one per trigger per alert, split by
# public watches (tool_watches) and private repos (GitHub App). Counting starts with
# the first re-scan cycle after the t28 reset (#292); earlier alerts are not counted.
ALERT_TRIGGER_CODES = (
    "answer_worse", "certified_lost", "score_drop", "definition_change",
    "skill_change", "sandbox_change", "icon_change", "good_news", "held",
)


async def count_watch_alert(codes: list[str] | tuple[str, ...], scope: str) -> None:
    """Bump ``watch_alert:<code>:<scope>`` (scope = public | private) for each code.
    Best-effort: never raises, so counting can never stop an alert."""
    try:
        from src.api.metrics_dashboard_router import bump_metric

        for code in codes:
            await bump_metric(f"watch_alert:{code}:{scope}")
    except Exception:
        logger.debug("watch alert counter failed", exc_info=True)


def alert_extra_reasons(triggers: list[tuple[str, str]]) -> str:
    """The answer / Certified reasons after the first, as "; answer changed; ...", for
    the notification body (the first reason is already in its lead sentence)."""
    return "".join(
        f"; {h}" for c, h in triggers[1:] if c in ("answer_worse", "certified_lost"))


def grade_change_payload(
    owner: str, repo: str, old_score, new_score, reason: str,
    triggers: list[tuple[str, str]], decision: dict,
    old_decision: str | None, old_certified: bool | None,
) -> dict:
    """The ``agentavow.alert.grade_change`` webhook body. ``reason`` is the first
    trigger (unchanged from before ``triggers`` existed); ``triggers`` / ``reasons``
    list every one this re-scan fired for, and ``old_decision`` /
    ``old_certified_mark`` are the answer and mark stored at the previous re-scan
    (null before one was stored). All additive."""
    return {
        "type": "agentavow.alert.grade_change",
        "owner": owner,
        "repo": repo,
        "old_score": old_score,
        "new_score": new_score,
        "reason": reason,
        "triggers": [c for c, _ in triggers],
        "reasons": [h for _, h in triggers],
        "old_decision": old_decision,
        "old_certified_mark": old_certified,
        **decision,
    }


def _grade_change_payload(w, new_score, reason: str, triggers: list[tuple[str, str]],
                          decision: dict) -> dict:
    """``grade_change_payload`` for a ``ToolWatch``."""
    return grade_change_payload(
        w.owner, w.repo, w.last_score, new_score, reason, triggers, decision,
        getattr(w, "last_decision", None), getattr(w, "last_certified", None))


async def _watcher_hook(db, watcher_id):
    """The watcher's active alert webhook, or None."""
    from sqlalchemy import select as _select

    from src.models import AlertWebhook

    return (await db.execute(
        _select(AlertWebhook).where(
            AlertWebhook.entity_id == watcher_id,
            AlertWebhook.active.is_(True),
        )
    )).scalar_one_or_none()


def _icon_alert_payload(w, new_score, old_fp, ws, decision: dict) -> dict:
    """What the icon_change webhook carries: the old and new icon fingerprints and the
    icon findings of the new scan (its current state, not a diff)."""
    return {
        "type": "agentavow.alert.icon_change",
        "event": "icon_change",
        "owner": w.owner,
        "repo": w.repo,
        "surface": getattr(w, "surface", "github") or "github",
        "score": new_score,
        "reason": "icon changed",
        "old_icon_fingerprint": old_fp,
        "new_icon_fingerprint": getattr(ws, "icon_digest", None),
        "icon_findings": list(getattr(ws, "icon_findings", None) or []),
        **decision,
    }


async def _icon_change_alert(db, w, new_score, old_fp, ws, decision: dict) -> None:
    """Notify the watcher that a watched MCP server serves different icons: an in-app
    watch_alert plus the signed webhook. Distinct from the definition-drift alert:
    icons are outside the signed tool digest, so the grade and attestation are not
    what changed. Account watches only: both channels need an account, and the email
    alert set (``render_watch_notification``) has no icon kind."""
    from datetime import datetime, timezone

    if getattr(w, "email_watch_id", None) is not None:
        return

    from src.api.notification_router import create_notification

    found = list(getattr(ws, "icon_findings", None) or [])
    worst = next((f for sev in ("high", "medium", "low") for f in found
                  if f.get("severity") == sev), None)
    title = f"{w.owner}/{w.repo} — icon changed"
    body = (
        "A tool you're watching now shows different icons than at the last check. Icons"
        " are not part of the signed tool definition, so the grade did not change for"
        " this; check the new icon before you trust it."
        + (f" New icon finding: {worst.get('name')}." if worst else "")
        + f" Now: {w_decision_phrase(decision)}."
    )
    try:
        await create_notification(
            db, w.watcher_id, "watch_alert", title, body,
            reference_id=f"{w.owner}/{w.repo}",
        )
    except Exception:
        logger.exception("icon watch notification failed for %s/%s", w.owner, w.repo)
    try:
        hook = await _watcher_hook(db, w.watcher_id)
        if hook is not None:
            from src.api.account_webhook_router import deliver_to_hook

            hook.last_status = await deliver_to_hook(
                hook, _icon_alert_payload(w, new_score, old_fp, ws, decision))
            hook.last_delivery_at = datetime.now(timezone.utc)
    except Exception:
        logger.debug("icon webhook delivery failed for %s/%s", w.owner, w.repo)


async def _stamp_watch_attempt(db, watch_id) -> None:
    """Record that the re-scan loop tried this watch now (``last_attempt_at``), for a
    watch whose scan failed. Fail-open: a stamp that can't be written is retried on
    the next pass."""
    from datetime import datetime, timezone

    from sqlalchemy import update

    from src.models import ToolWatch

    try:
        await db.execute(update(ToolWatch).where(ToolWatch.id == watch_id)
                         .values(last_attempt_at=datetime.now(timezone.utc)))
        await db.commit()
    except Exception:
        logger.debug("watch attempt stamp failed for %s", watch_id)
        try:
            await db.rollback()
        except Exception:
            pass


async def _run_watch_rescan(limit: int = 200) -> None:
    from datetime import datetime, timezone

    from sqlalchemy import select

    from src.api.notification_router import create_notification
    from src.database import async_session
    from src.models import Entity, ToolWatch

    async with async_session() as db:
        # Least recently TRIED first (never tried first), so every watch gets its turn
        # when there are more than ``limit``: a watch whose scan keeps failing is
        # stamped too and goes to the back, rather than holding the front forever.
        watches = (
            await db.execute(
                select(ToolWatch).where(ToolWatch.active.is_(True))
                .order_by(ToolWatch.last_attempt_at.asc().nulls_first())
                .limit(limit))
        ).scalars().all()

    from src.jobs.watch_alert_hold import score_alerts_held
    from src.scanner.behavioral.trigger import cached_scan_data, on_watch_rescan

    # A planned catalog re-score holds back score-change alerts for this pass; the new
    # score still becomes the baseline. Definition drift and sandbox changes still alert.
    held = await score_alerts_held()
    if held:
        logger.warning("watch re-scan: score-change alerts held (planned re-score)")
    held_count = 0

    from src.api.watch_email_router import (
        account_watch_email_extras,
        send_email_watch_alert,
        watch_adoption,
    )

    for w in watches:
        async with async_session() as db:
            w_surface = getattr(w, "surface", "github") or "github"
            # A watch made by email, with no account (src/api/watch_email_router.py).
            by_email = getattr(w, "email_watch_id", None) is not None
            # Previous cached scan — the baseline for the on-change sandbox trigger.
            prev_scan = await cached_scan_data(w_surface, w.owner, w.repo)
            try:
                from src.api.watch_router import scan_watch_target_detail
                ws = await scan_watch_target_detail(w_surface, w.owner, w.repo, db)
                new_score, new_digest = ws.score, ws.digest
            except Exception:
                new_score = None
            if new_score is None:
                # Scan failed this cycle: retry next time, don't false-alert. Stamp the
                # attempt so this watch goes to the back of the queue (see above).
                await _stamp_watch_attempt(db, w.id)
                continue
            # On-change sandbox trigger: a new version / tool digest drops the cached
            # block and re-runs; a watched coordinate with no block gets one queued.
            await on_watch_rescan(
                w_surface, w.owner, w.repo, prev_scan, ws.data,
                new_digest=new_digest, last_manifest_digest=w.last_manifest_digest,
            )
            # Behavioral drift — read-only against the public scan's cache; a watch
            # whose coordinate has no sandbox block keeps its baseline untouched.
            b_block = await _watch_behavioral_block(ws.data)
            w_decision = (
                ws.decision if getattr(ws, "decision", None) is not None
                else _watch_decision(
                    ws.data, await _watch_decision_block(w_surface, w.owner, w.repo,
                                                         ws.data, b_block)))
            b_change, b_baseline = _behavioral_change(
                getattr(w, "last_behavioral_digest", None), _behavioral_fingerprint(b_block),
            )
            dropped = (
                w.last_score is not None and new_score is not None and new_score < w.last_score - 5
            )
            drift, baseline_digest = _watch_digest_state(w.last_manifest_digest, new_digest)
            # Icons (live MCP): not in the signed digest, so a separate unsigned
            # fingerprint. Same rules as the digest: no fingerprint this cycle is no
            # change and keeps the baseline; a first observation sets it silently.
            icon_changed, icon_baseline = _watch_digest_state(
                getattr(w, "last_icon_digest", None), getattr(ws, "icon_digest", None))
            # Skills (live MCP): the signed skill manifest digest, or the "no skills"
            # marker. Same rules: no observation keeps the baseline, and a watch with
            # no baseline (every watch from before the column) sets it silently.
            skills_changed, skill_baseline = _watch_digest_state(
                getattr(w, "last_skill_digest", None), getattr(ws, "skill_digest", None))
            improved = (
                w.last_score is not None and new_score is not None
                and new_score > w.last_score + 5
            )
            # The answer (safe / review / do_not_connect) and the Certified mark, against
            # the ones stored at the last re-scan. A watch with no stored answer yet
            # sets it silently.
            answer = AnswerChange(getattr(w, "last_decision", None),
                                  getattr(w, "last_certified", None), w_decision)
            if held and (dropped or improved or answer.moved):
                # A planned re-score moves answers the same way it moves scores.
                held_count += 1
                dropped = improved = False
                answer.absorb()
                await count_watch_alert(["held"], "public")
            old_phrase = _answer_phrase(
                getattr(w, "last_decision", None), getattr(w, "last_certified", None))
            # Every reason this one re-scan alerts for, most important first. One
            # alert carries them all; ``reason`` stays the first, as before.
            triggers = alert_triggers(dropped, drift, answer, skills=skills_changed)
            answer_alert = answer.worse or answer.certified_lost
            if triggers:
                await count_watch_alert([c for c, _ in triggers], "public")
                reason = triggers[0][1]
                extra = alert_extra_reasons(triggers)
                title = f"{w.owner}/{w.repo} — {reason}"
                body = (
                    f"A tool you're watching changed: {reason}"
                    + (f" ({w.last_score} -> {new_score})" if dropped else "")
                    + extra
                    + (f" (was: {old_phrase})" if answer_alert else "")
                    + f". Now: {w_decision_phrase(w_decision)}."
                )
                kind = ("drop" if dropped else "drift" if drift
                        else "skills" if skills_changed else "answer")
                if by_email:
                    # A watch made by email, no account: the email is the only channel.
                    try:
                        await send_email_watch_alert(
                            db, w, kind, w.last_score, new_score, decision=w_decision,
                            old_decision=_old_decision(w) if answer_alert else None)
                    except Exception:
                        logger.debug("email-watch alert failed for %s/%s", w.owner, w.repo)
                else:
                    try:
                        await create_notification(
                            db, w.watcher_id, "watch_alert", title, body,
                            reference_id=f"{w.owner}/{w.repo}",
                        )
                    except Exception:
                        logger.exception(
                            "watch notification failed for %s/%s", w.owner, w.repo)
                try:
                    watcher = None if by_email else await db.get(Entity, w.watcher_id)
                    if watcher is not None and watcher.email:
                        from src.email import render_watch_notification, send_email

                        footer, unsub = await account_watch_email_extras(
                            db, await db.get(ToolWatch, w.id) or w)
                        subj, html = render_watch_notification(
                            kind,
                            w.owner, w.repo, w.last_score, new_score,
                            decision=w_decision,
                            old_decision=_old_decision(w) if answer_alert else None,
                            footer_html=footer,
                            adoption=await watch_adoption(w_surface, w.owner, w.repo),
                        )
                        await send_email(watcher.email, subj, html, headers=unsub,
                                         kind="alert")
                except Exception:
                    pass
                # Webhook alert-delivery — POST to the watcher's configured URL.
                try:
                    hook = None if by_email else await _watcher_hook(db, w.watcher_id)
                    if hook is not None:
                        from src.api.account_webhook_router import deliver_to_hook

                        hook.last_status = await deliver_to_hook(
                            hook, _grade_change_payload(
                                w, new_score, reason, triggers, w_decision))
                        hook.last_delivery_at = datetime.now(timezone.utc)
                except Exception:
                    logger.debug("webhook alert delivery failed for %s/%s", w.owner, w.repo)
            elif improved or answer.better or answer.certified_gained:
                # Good news — a watched tool got safer. A lighter, positive nudge
                # (also a reason to bring the watcher back to the site): in-app and
                # email, never the webhook.
                await count_watch_alert(["good_news"], "public")
                answer_up = answer.better or answer.certified_gained
                if improved:
                    title = f"{w.owner}/{w.repo} — score improved 🎉"
                    body = (
                        f"Good news: a tool you're watching improved "
                        f"({w.last_score} → {new_score}/100). "
                        + (f"Was: {old_phrase}. " if answer_up else "")
                        + f"Now: {w_decision_phrase(w_decision)}."
                    )
                else:
                    what = ("answer improved" if answer.better
                            else "earned the Certified mark")
                    title = f"{w.owner}/{w.repo} — {what} 🎉"
                    body = (
                        f"Good news: a tool you're watching improved. Was: {old_phrase}. "
                        f"Now: {w_decision_phrase(w_decision)}."
                    )
                good_kind = "improve" if improved else "answer_improve"
                try:
                    if by_email:
                        await send_email_watch_alert(
                            db, w, good_kind, w.last_score, new_score, decision=w_decision,
                            old_decision=_old_decision(w) if answer_up else None)
                    else:
                        await create_notification(
                            db, w.watcher_id, "watch_good_news", title, body,
                            reference_id=f"{w.owner}/{w.repo}",
                        )
                        watcher = await db.get(Entity, w.watcher_id)
                        if watcher is not None and watcher.email:
                            from src.email import render_watch_notification, send_email
                            footer, unsub = await account_watch_email_extras(
                                db, await db.get(ToolWatch, w.id) or w)
                            subj, html = render_watch_notification(
                                good_kind,
                                w.owner, w.repo, w.last_score, new_score,
                                decision=w_decision,
                                old_decision=_old_decision(w) if answer_up else None,
                                footer_html=footer,
                                adoption=await watch_adoption(
                                    w_surface, w.owner, w.repo),
                            )
                            await send_email(watcher.email, subj, html, headers=unsub,
                                             kind="alert")
                except Exception:
                    logger.debug("good-news notification failed for %s/%s", w.owner, w.repo)
            # Sandbox, icon and sandbox-improved notes go to the in-app feed and the
            # webhook, which a watch made by email (no account) doesn't have.
            if b_change == "alert" and b_block is not None and not by_email:
                # Something the sandbox did not see last time: a new behavioral finding,
                # a new undeclared egress host, or canary exfiltration. Same channels as
                # a score drop / definition drift: notification + signed webhook.
                rules = _behavioral_rules(b_block)
                hosts = sorted({str(h) for h in (b_block.get("unexpected_egress") or [])})
                what = ", ".join(rules[:3] + hosts[:3]) or "runtime behavior"
                await count_watch_alert(["sandbox_change"], "public")
                title = f"{w.owner}/{w.repo} — sandbox behavior changed"
                body = (
                    f"A tool you're watching behaves differently in the sandbox: {what}. "
                    f"Now: {w_decision_phrase(w_decision)}."
                )
                try:
                    await create_notification(
                        db, w.watcher_id, "watch_alert", title, body,
                        reference_id=f"{w.owner}/{w.repo}",
                    )
                except Exception:
                    logger.exception(
                        "behavioral watch notification failed for %s/%s", w.owner, w.repo)
                try:
                    hook = await _watcher_hook(db, w.watcher_id)
                    if hook is not None:
                        from src.api.account_webhook_router import deliver_to_hook

                        hook.last_status = await deliver_to_hook(
                            hook, {**_behavioral_alert_payload(
                                w, b_block, new_score,
                                (ws.data or {}).get("package_coordinate")), **w_decision})
                        hook.last_delivery_at = datetime.now(timezone.utc)
                except Exception:
                    logger.debug(
                        "behavioral webhook delivery failed for %s/%s", w.owner, w.repo)
            if icon_changed and not by_email:
                await count_watch_alert(["icon_change"], "public")
                await _icon_change_alert(
                    db, w, new_score, getattr(w, "last_icon_digest", None), ws, w_decision)
            if b_change == "improved" and not by_email:
                # Findings went away — a lighter, positive note, not an alert.
                try:
                    await create_notification(
                        db, w.watcher_id, "watch_good_news",
                        f"{w.owner}/{w.repo} — sandbox behavior improved",
                        "Good news: a tool you're watching no longer shows behavioral "
                        "findings it had on its last sandbox run.",
                        reference_id=f"{w.owner}/{w.repo}",
                    )
                except Exception:
                    logger.debug(
                        "behavioral good-news notification failed for %s/%s", w.owner, w.repo)
            fresh = await db.get(ToolWatch, w.id)
            if fresh is not None:
                fresh.last_score = new_score
                fresh.last_manifest_digest = baseline_digest
                fresh.last_behavioral_digest = b_baseline
                fresh.last_icon_digest = icon_baseline
                fresh.last_skill_digest = skill_baseline
                fresh.last_decision = answer.decision_baseline
                fresh.last_certified = answer.certified_baseline
                fresh.last_checked_at = datetime.now(timezone.utc)
                fresh.last_attempt_at = fresh.last_checked_at
                await db.commit()
    if held:
        logger.warning("watch re-scan: %d score-change alert(s) held back", held_count)


async def _watch_rescan_loop(interval: int = WATCH_RESCAN_INTERVAL) -> None:
    logger.info("Watch re-scan loop started (interval=%ds)", interval)
    while True:
        try:
            await _run_watch_rescan()
        except Exception:
            logger.exception("Watch re-scan loop iteration failed")
        await asyncio.sleep(interval)


# GitHub App private-repo re-scan: daily, re-scan every connected (non-revoked)
# installation's repos and alert the owner on grade drops / definition drift.
APP_RESCAN_INTERVAL = 24 * 60 * 60


async def _run_app_rescan(limit: int = 100) -> None:
    """Re-scan every connected, non-revoked GitHub App installation's private
    repos. Own session per install, fail-open — one bad installation can't sink
    the rest."""
    from sqlalchemy import select

    from src.database import async_session
    from src.jobs.app_scan import list_claimed, scan_installation
    from src.models import GitHubAppInstallation

    async with async_session() as db:
        installs = (
            await db.execute(
                select(GitHubAppInstallation)
                .where(GitHubAppInstallation.revoked_at.is_(None))
                .limit(limit)
            )
        ).scalars().all()

    for inst in installs:
        async with async_session() as db:
            try:
                summary = await scan_installation(db, inst)
                await db.commit()
                # Repos added to the installation were claimed on this pass: the
                # public ones are listed now that the claims are committed.
                await list_claimed(summary)
                if summary.get("scanned"):
                    logger.info("App re-scan: %s", summary)
            except Exception:
                logger.exception(
                    "App re-scan failed for installation %s", inst.installation_id
                )


# Automatic catalog listings of just-claimed public tools that a request didn't run
# itself (a connect runs only the first few): a few per tick.
AUTO_LIST_INTERVAL = 10 * 60


async def _auto_list_loop(interval: int = AUTO_LIST_INTERVAL) -> None:
    from src.api.account_claims_router import drain_auto_list

    logger.info("Auto-list loop started (interval=%ds)", interval)
    while True:
        try:
            await drain_auto_list()
        except Exception:
            logger.exception("Auto-list loop iteration failed")
        await asyncio.sleep(interval)


# Store feeds: daily, re-read every store's feed_url and sync it as the store's whole
# catalog (src/stores.py). Off unless STORE_FEED_SYNC_ENABLED.
STORE_FEED_INTERVAL = 24 * 60 * 60


async def _store_feed_loop(interval: int = STORE_FEED_INTERVAL) -> None:
    logger.info("Store feed loop started (interval=%ds)", interval)
    while True:
        try:
            from src.stores import run_daily_feeds
            await run_daily_feeds()
        except Exception:
            logger.exception("Store feed loop iteration failed")
        await asyncio.sleep(interval)


async def _app_rescan_loop(interval: int = APP_RESCAN_INTERVAL) -> None:
    logger.info("App re-scan loop started (interval=%ds)", interval)
    while True:
        try:
            await _run_app_rescan()
        except Exception:
            logger.exception("App re-scan loop iteration failed")
        await asyncio.sleep(interval)


# Catalog re-scan + growth: keep the browse catalog fresh (re-scan the stalest
# community_scans rows) and grow it (backfill the launch-corpus error backlog into
# community_scans via the now-more-precise live scanners). Without this, only
# watched/claimed/registered tools get routine re-scans and the catalog goes stale.
_CATALOG_RESCAN_DEFAULT_INTERVAL = 6 * 60 * 60
_backfill_offset = 0          # progressive cursor over the backfill target list
_discovery_cursor = 0         # rotates (surface, registry-page) across discovery cycles
_openclaw_backfill_cache: list | None = None
_curated_seed_cache: list | None = None


def _curated_seed_targets() -> list[tuple[str, str, str]]:
    """Curated, recognizable agent-ecosystem tools (data/curated-seed.json) — scanned
    into community_scans each cycle so the browse catalog LEADS with tools people
    actually use, not just the launch scrape. Returns [(surface, owner, repo), ...]."""
    global _curated_seed_cache
    if _curated_seed_cache is not None:
        return _curated_seed_cache
    import json
    from pathlib import Path

    out: list[tuple[str, str, str]] = []
    try:
        # Lives under launch-scans/ because that's the data subdir mounted into the
        # container (the rest of data/ is gitignored + not mounted).
        path = (
            Path(__file__).resolve().parents[2]
            / "data" / "launch-scans" / "curated-seed.json"
        )
        doc = json.loads(path.read_text())
        for name in doc.get("npm", []) or []:
            out.append(("npm", "npm", str(name)))
        for name in doc.get("pypi", []) or []:
            out.append(("pypi", "pypi", str(name)))
        for name in doc.get("crates", []) or []:
            out.append(("crates", "crates", str(name)))
        for name in doc.get("huggingface", []) or []:
            # HF coordinate is org/model — carried whole in `repo`.
            out.append(("huggingface", "huggingface", str(name)))
        for name in doc.get("docker", []) or []:
            # Image coordinate (namespace/name or library/name) carried whole in `repo`.
            out.append(("docker", "docker", str(name)))
        for url in doc.get("mcp", []) or []:
            out.append(("mcp", "mcp", str(url)))
        for pair in doc.get("openclaw", []) or []:
            if isinstance(pair, (list, tuple)) and len(pair) == 2:
                out.append(("openclaw", str(pair[0]), str(pair[1])))
    except Exception:
        logger.debug("curated seed load failed", exc_info=True)
    _curated_seed_cache = out
    return out


def _openclaw_backfill_targets() -> list[tuple[str, str, str]]:
    """Coordinates for launch-corpus OpenClaw skills that errored / never graded —
    the biggest re-scan opportunity now that skill scanning is more precise. Cached;
    the file is static in the image. Returns [(surface, owner, repo), ...]."""
    global _openclaw_backfill_cache
    if _openclaw_backfill_cache is not None:
        return _openclaw_backfill_cache
    import json
    from pathlib import Path

    out: list[tuple[str, str, str]] = []
    try:
        path = (
            Path(__file__).resolve().parents[2]
            / "data" / "launch-scans" / "openclaw-results.json"
        )
        doc = json.loads(path.read_text())
        for e in (doc.get("repos") or []):
            if not isinstance(e, dict):
                continue
            # Only re-scan the ones that errored or never got a score.
            if e.get("trust_score") is not None and not e.get("error"):
                continue
            full = str(e.get("repo") or "")
            if "/" in full:
                owner, repo = full.split("/", 1)
                if owner and repo:
                    out.append(("openclaw", owner.strip(), repo.strip()))
    except Exception:
        logger.debug("openclaw backfill target load failed", exc_info=True)
    _openclaw_backfill_cache = out
    return out


async def _rescan_catalog_row(surface: str, owner: str, repo: str, db) -> bool:
    """Re-scan one catalog coordinate by surface and upsert the fresh grade into
    community_scans, then computes + persists adoption (the loop is where adoption is
    populated — kept off the live scan path to keep user scans fast). Fail-open."""
    surface = (surface or "github").lower()
    try:
        from src.scanner.behavioral.trigger import (
            cached_scan_data,
            on_scan_change,
            set_scan_cache,
        )
        # The previous cached scan (fresh or 7d stale copy) is the baseline the
        # on-change sandbox trigger diffs the fresh scan against. Read it BEFORE the
        # re-scan overwrites it.
        prev = await cached_scan_data(surface, owner, repo)
        if surface == "github":
            from src.api.public_scan_router import public_scan
            from src.scanner.behavioral.slots import low_priority
            # public_scan re-scans and captures into community_scans itself. Any
            # sandbox run it starts is background re-score work: LOW priority.
            with low_priority():
                await public_scan(owner=owner, repo=repo, force=True, behavioral=False,
                                  db=db)
            await _store_catalog_adoption(surface, owner, repo, db)
            # Version / tool-digest moved → drop the cached sandbox block, re-run.
            fresh = await cached_scan_data(surface, owner, repo, stale=False)
            if fresh:
                await on_scan_change(surface, owner, repo, prev, fresh)
            return True
        from src.api.public_scan_router import (
            _capture_community_scan,
            _scan_result_to_dict,
        )
        from src.scanner.scan import scan_mcp, scan_package, scan_skill

        if surface in ("npm", "pypi", "crates", "huggingface", "docker"):
            result = await scan_package(surface, repo)
        elif surface == "mcp":
            result = await scan_mcp(repo)
        elif surface == "openclaw":
            result = await scan_skill(owner, repo)
            # A launch skill row with no SKILL.md (or a deleted repo) would otherwise
            # keep its corpus verdict forever: record it so the catalog lists it as
            # the repo (or drops it). src/api/catalog_skill_rows.py.
            from src.api.catalog_skill_rows import note_skill_scan
            await note_skill_scan(owner, repo, getattr(result, "error", None))
        else:
            return False
        if getattr(result, "error", None):
            return False
        data = _scan_result_to_dict(result)
        await _capture_community_scan(owner, repo, data, db, surface=surface)
        await _store_catalog_adoption(surface, owner, repo, db)
        # Mirror the public endpoint's cache write so the next cycle has a baseline
        # to diff and the behavioral backfill has scan data to shape a target from.
        await set_scan_cache(surface, owner, repo, data)
        await on_scan_change(surface, owner, repo, prev, data)
        return True
    except Exception:
        logger.debug("catalog re-scan failed for %s %s/%s", surface, owner, repo, exc_info=True)
        return False


async def _store_catalog_adoption(surface: str, owner: str, repo: str, db) -> None:
    """Compute adoption for a coordinate and persist it on its community_scans row so
    Browse can filter/sort by 'widely relied upon'. Best-effort; never blocks a scan."""
    try:
        from sqlalchemy import update

        from src.api.public_scan_router import surface_adoption_summary
        from src.models import CommunityScan

        score, count, unit = await surface_adoption_summary(surface, owner, repo)
        if score is None and count is None:
            return
        await db.execute(
            update(CommunityScan)
            .where(
                CommunityScan.surface == surface,
                CommunityScan.owner == owner,
                CommunityScan.repo == repo,
            )
            .values(adoption_score=score, adoption_count=count, adoption_unit=unit)
        )
        await db.commit()
    except Exception:
        logger.debug("adoption persist failed for %s %s/%s", surface, owner, repo, exc_info=True)


# Page keys of corpus rows whose re-scan failed in this process (a deleted or private
# repo), so the supersede step does not retry them every cycle ahead of the rest.
_supersede_failed: set[str] = set()


async def _rescan_stale_corpus_rows(gh_ok: bool, spacing: float) -> int:
    """Scan up to ``catalog_supersede_limit`` launch-corpus rows that have no live scan
    for their page (see scan_catalog_router.stale_corpus_targets). Returns how many
    landed. GitHub-backed targets wait while the GitHub budget is low."""
    from src.config import settings

    limit = getattr(settings, "catalog_supersede_limit", 30)
    if limit <= 0:
        return 0
    from src.api.scan_catalog_router import (
        _fetch_community_rows,
        page_key,
        stale_corpus_targets,
    )
    from src.database import async_session

    async with async_session() as db:
        live = await _fetch_community_rows(db)
    if live is None:
        return 0  # DB read failed: every corpus row would look unscanned
    live_keys = {k for k in (page_key(r) for r in live) if k}
    targets = await asyncio.to_thread(
        stale_corpus_targets, live_keys, limit, set(_supersede_failed))
    done = 0
    for key, surface, owner, repo in targets:
        if surface in ("github", "openclaw") and not gh_ok:
            continue
        async with async_session() as db:
            if await _rescan_catalog_row(surface, owner, repo, db):
                done += 1
            else:
                _supersede_failed.add(key)
        await asyncio.sleep(spacing)
    return done


async def _run_catalog_rescan() -> None:
    global _backfill_offset, _discovery_cursor
    from src.config import settings

    if not getattr(settings, "scheduler_catalog_rescan", True):
        return
    from sqlalchemy import select

    from src.database import async_session
    from src.models import CommunityScan

    spacing = getattr(settings, "catalog_rescan_spacing_seconds", 1.5)

    # GitHub budget gate: skip the GitHub-heavy work (repo/skill scans, backfill) when
    # the token is dead or the budget is low, so this never starves live user scans.
    # Registry surfaces (npm/pypi/mcp) don't touch GitHub, so they run regardless.
    gh_ok = True
    try:
        from src.jobs.scan_health import check_and_alert_token
        health = await check_and_alert_token()
        min_budget = getattr(settings, "security_rescan_min_budget", 300)
        gh_ok = not health.dead and (health.remaining is None or health.remaining >= min_budget)
    except Exception:
        gh_ok = True  # probe failure shouldn't block registry re-scans

    # (a) Freshness — re-scan the stalest community_scans rows (surface-aware) so
    # on-demand catalog grades stay current instead of frozen at first-scan time.
    fresh_n = getattr(settings, "catalog_rescan_fresh_limit", 60)
    from src.api.scan_catalog_router import CERTIFIED_MARK_SINCE
    async with async_session() as db:
        # A stored A+ written before the Certified display rule only keeps its mark
        # through a 7-day cached copy of its scan; re-scan those FIRST so the fresh
        # grade (written under the rule) is stored and the mark can't lapse silently.
        pre_rule = (await db.execute(
            select(CommunityScan.surface, CommunityScan.owner, CommunityScan.repo)
            .where(CommunityScan.grade == "A+",
                   CommunityScan.last_scanned_at < CERTIFIED_MARK_SINCE)
            .order_by(CommunityScan.last_scanned_at.asc()).limit(fresh_n)
        )).all()
        stalest = (await db.execute(
            select(CommunityScan.surface, CommunityScan.owner, CommunityScan.repo)
            .order_by(CommunityScan.last_scanned_at.asc()).limit(fresh_n)
        )).all()
    rows = list(dict.fromkeys([tuple(r) for r in pre_rule] + [tuple(r) for r in stalest]))
    rows = rows[:max(fresh_n, len(pre_rule))]
    refreshed = 0
    for surface, owner, repo in rows:
        surf = (surface or "github").lower()
        if surf in ("github", "openclaw") and not gh_ok:
            continue  # GitHub-backed; skip under low budget
        async with async_session() as db:
            if await _rescan_catalog_row(surf, owner, repo, db):
                refreshed += 1
        await asyncio.sleep(spacing)

    # (a2) Supersede — launch-corpus rows whose page has no live scan yet (Browse lists
    # the stale corpus answer until one lands, e.g. skyvern's 0 / Do not connect MCP
    # registry row). Scanning them into community_scans retires those rows for good.
    superseded = await _rescan_stale_corpus_rows(gh_ok, spacing)

    # (b) Growth — curated seed FIRST (recognizable flagships; keep them fresh every
    # cycle), then work through the OpenClaw launch-corpus error backlog by cursor.
    seeded = 0
    for surface, owner, repo in _curated_seed_targets():
        if surface in ("github", "openclaw") and not gh_ok:
            continue  # only the openclaw seed needs GitHub; npm/pypi/mcp don't
        async with async_session() as db:
            if await _rescan_catalog_row(surface, owner, repo, db):
                seeded += 1
        await asyncio.sleep(spacing)

    back_n = getattr(settings, "catalog_backfill_limit", 40)
    targets = _openclaw_backfill_targets()
    added = 0
    if targets and back_n > 0 and gh_ok:
        start = _backfill_offset % len(targets)
        batch = targets[start:start + back_n]
        for surface, owner, repo in batch:
            async with async_session() as db:
                if await _rescan_catalog_row(surface, owner, repo, db):
                    added += 1
            await asyncio.sleep(spacing)
        _backfill_offset = (start + back_n) % len(targets)

    # (c) Discovery — pull the most-depended-upon packages per registry (ecosyste.ms)
    # and scan the ones we haven't graded yet, capped per cycle. These are the tools
    # agents actually pull, so they're the highest-value catalog additions. Page-rotated
    # so it works down the long tail instead of re-scanning the head forever.
    disc_n = getattr(settings, "catalog_discovery_limit", 12)
    discovered = 0
    if disc_n > 0:
        from sqlalchemy import func, select

        from src.models import CommunityScan
        from src.scanner.adoption_sources import discover_top_packages
        disc_surfaces = (("npm", "npmjs.org"), ("pypi", "pypi.org"), ("crates", "crates.io"))
        surf, registry = disc_surfaces[_discovery_cursor % len(disc_surfaces)]
        page = (_discovery_cursor // len(disc_surfaces)) % 40 + 1  # walk pages 1..40 of the tail
        names = await discover_top_packages(registry, per_page=50, page=page)
        for name in names:
            if discovered >= disc_n:
                break
            async with async_session() as db:
                seen = await db.scalar(
                    select(func.count()).select_from(CommunityScan).where(
                        CommunityScan.surface == surf, CommunityScan.repo == name,
                    )
                )
                if seen:
                    continue
                if await _rescan_catalog_row(surf, surf, name, db):
                    discovered += 1
            await asyncio.sleep(spacing)
        _discovery_cursor += 1

    # (d) Recovery: a launch skill row listed as its repo (no SKILL.md) is no longer
    # skill-scanned by the passes above. Skill-scan the ones due for a recheck so a repo
    # that gained a SKILL.md gets its skill row back (src/api/catalog_skill_rows.py).
    rechecked = await _recheck_skill_rows(gh_ok, spacing)

    if refreshed or superseded or seeded or added or discovered or rechecked:
        logger.info(
            "Catalog re-scan: refreshed %d community rows, %d stale corpus rows, "
            "%d curated seed, %d launch-corpus backfill, %d discovered, "
            "%d skill rows recovered",
            refreshed, superseded, seeded, added, discovered, rechecked,
        )


async def _recheck_skill_rows(gh_ok: bool, spacing: float) -> int:
    """Skill-scan the ``no_skill_md`` overlay entries due for a recheck. Each is marked
    checked first, so a transient failure waits for the next recheck window instead of
    retrying every cycle. Returns how many scanned successfully (and so recovered)."""
    if not gh_ok:
        return 0
    from src.config import settings

    limit = getattr(settings, "catalog_skill_recheck_limit", 10)
    from src.api import catalog_skill_rows as sr
    from src.database import async_session

    done = 0
    for owner, repo in await asyncio.to_thread(sr.recheck_targets, limit):
        sr.mark_checked(f"{owner}/{repo}")
        async with async_session() as db:
            if await _rescan_catalog_row("openclaw", owner, repo, db):
                done += 1
        await asyncio.sleep(spacing)
    return done


async def _catalog_rescan_loop(interval: int | None = None) -> None:
    from src.config import settings

    interval = interval or getattr(
        settings, "catalog_rescan_interval_sec", _CATALOG_RESCAN_DEFAULT_INTERVAL
    )
    logger.info("Catalog re-scan loop started (interval=%ds)", interval)
    # Delay the first run so it doesn't scan-storm (CPU/memory) during the post-deploy
    # cold-start window when live traffic is also warming up.
    await asyncio.sleep(getattr(settings, "catalog_rescan_startup_delay_sec", 300))
    while True:
        try:
            await _run_catalog_rescan()
        except Exception:
            logger.exception("Catalog re-scan loop iteration failed")
        await asyncio.sleep(interval)


async def _behavioral_eval_loop(interval: int | None = None) -> None:
    """Weekly behavioral eval (fixtures + known-good corpus through the sandbox). Lives
    inside the scheduler's single-worker lock like every other loop here. The first
    run waits an hour so a fresh deploy is not spending sandbox slots on itself while
    live traffic warms up; a run already in progress (admin trigger) is skipped."""
    from src.config import settings

    interval = interval or int(
        getattr(settings, "behavioral_eval_interval_hours", 168) or 168) * 60 * 60
    logger.info("Behavioral eval loop started (interval=%ds)", interval)
    await asyncio.sleep(getattr(settings, "behavioral_eval_startup_delay_sec", 3600))
    while True:
        try:
            if (getattr(settings, "behavioral_eval_enabled", True)
                    and getattr(settings, "scanner_behavioral_enabled", False)):
                from src.jobs.behavioral_eval import EvalAlreadyRunningError, run_behavioral_eval

                try:
                    await run_behavioral_eval(reason="scheduled")
                except EvalAlreadyRunningError:
                    logger.info("Behavioral eval skipped: a run is already in progress")
            else:
                logger.debug("Behavioral eval skipped: behavioral tier or eval disabled")
        except Exception:
            logger.exception("Behavioral eval loop iteration failed")
        await asyncio.sleep(interval)


async def start_scheduler(interval: int | None = None) -> asyncio.Task | None:
    """Start the background scheduler task.

    Uses a Redis distributed lock (SET NX) so only one uvicorn worker
    runs the scheduler, even when multiple workers are started.
    Returns the asyncio.Task, or None if another worker holds the lock.
    Safe to call multiple times -- subsequent calls are no-ops.
    """
    global _scheduler_task, _reply_monitor_task, _reply_drafter_task
    global _reply_poster_task
    global _starter_pack_task, _auto_follow_task, _security_scan_task
    global _api_health_task, _github_budget_task, _lock_refresh_task
    global _mcp_probe_task, _mcp_reject_task

    if _scheduler_task is not None and not _scheduler_task.done():
        logger.debug("Scheduler already running, skipping start")
        return _scheduler_task

    # Acquire distributed lock via Redis SET NX
    try:
        from src.redis_client import get_redis

        r = get_redis()
        acquired = await r.set(
            SCHEDULER_LOCK_KEY, "1", nx=True, ex=SCHEDULER_LOCK_TTL,
        )
        if not acquired:
            logger.info(
                "Scheduler lock held by another worker, skipping start"
            )
            return None
        logger.info("Scheduler lock acquired (TTL=%ds)", SCHEDULER_LOCK_TTL)
    except Exception:
        logger.warning(
            "Redis unavailable for scheduler lock — starting scheduler "
            "anyway (single-worker fallback)",
            exc_info=True,
        )

    # Start lock refresh task
    if _lock_refresh_task is None or _lock_refresh_task.done():
        _lock_refresh_task = asyncio.create_task(
            _lock_refresh_loop(), name="scheduler-lock-refresh",
        )

    effective_interval = interval or SCHEDULER_INTERVAL
    _scheduler_task = asyncio.create_task(
        _scheduler_loop(effective_interval),
        name="background-scheduler",
    )
    logger.info("Scheduler task created (interval=%ds)", effective_interval)

    # Reply Guy fast-loop tasks (gated by reply_guy_enabled inside each loop)
    from src.config import settings as _sched_settings

    # Job 20: API health check (15-minute loop)
    if _api_health_task is None or _api_health_task.done():
        _api_health_task = asyncio.create_task(
            _api_health_loop(),
            name="api-health-check",
        )
        logger.info(
            "API health check task created (interval=%ds)",
            API_HEALTH_CHECK_INTERVAL,
        )

    # Job 23: GitHub budget probe (short loop — keeps the degradation flag fresh)
    if _github_budget_task is None or _github_budget_task.done():
        _github_budget_task = asyncio.create_task(
            _github_budget_loop(),
            name="github-budget-probe",
        )
        logger.info(
            "GitHub budget probe task created (interval=%ds)",
            _sched_settings.github_budget_probe_interval_seconds,
        )

    # Job 19: Security re-scan (daily loop, checks 7-day cutoff internally)
    if _security_scan_task is None or _security_scan_task.done():
        _security_scan_task = asyncio.create_task(
            _security_scan_loop(),
            name="security-scan",
        )
        logger.info(
            "Security scan task created (interval=%ds)",
            SECURITY_SCAN_INTERVAL,
        )

    # Job 16: Bluesky starter pack refresh (30-day loop)
    if _sched_settings.starter_pack_refresh_enabled:
        if _starter_pack_task is None or _starter_pack_task.done():
            _starter_pack_task = asyncio.create_task(
                _starter_pack_loop(),
                name="bluesky-starter-pack-refresh",
            )
            logger.info(
                "Bluesky starter pack task created (interval=%ds)",
                STARTER_PACK_INTERVAL,
            )

    # Job 18: Auto-follow Bluesky reply targets (daily). Off unless AUTO_FOLLOW_ENABLED.
    if _sched_settings.auto_follow_enabled and (
        _auto_follow_task is None or _auto_follow_task.done()
    ):
        _auto_follow_task = asyncio.create_task(
            _auto_follow_loop(),
            name="auto-follow-bluesky",
        )
        logger.info(
            "Auto-follow task created (interval=%ds)",
            AUTO_FOLLOW_INTERVAL,
        )

    if _sched_settings.reply_guy_enabled:
        if _reply_monitor_task is None or _reply_monitor_task.done():
            _reply_monitor_task = asyncio.create_task(
                _reply_monitor_loop(),
                name="reply-guy-monitor",
            )
            logger.info(
                "Reply guy monitor task created (interval=%ds)",
                REPLY_MONITOR_INTERVAL,
            )
        if _reply_drafter_task is None or _reply_drafter_task.done():
            _reply_drafter_task = asyncio.create_task(
                _reply_drafter_loop(),
                name="reply-guy-drafter",
            )
            logger.info(
                "Reply guy drafter task created (interval=%ds)",
                REPLY_DRAFTER_INTERVAL,
            )
        if _reply_poster_task is None or _reply_poster_task.done():
            _reply_poster_task = asyncio.create_task(
                _reply_poster_loop(),
                name="reply-guy-poster",
            )
            logger.info(
                "Reply guy auto-poster task created (interval=%ds)",
                REPLY_POSTER_INTERVAL,
            )

    # Job 22: Weekly marketing sync (Fridays)
    asyncio.create_task(
        _marketing_sync_loop(),
        name="marketing-sync",
    )

    # Job 23: Weekly developer-discovery radar (Mondays) — fills the outreach queue
    asyncio.create_task(
        _developer_radar_loop(),
        name="developer-radar",
    )

    asyncio.create_task(
        _watch_rescan_loop(),
        name="watch-rescan",
    )

    # The monthly email about unsafe tools (1st of the month, 16:00 UTC by default).
    # Sends nothing until DIGEST_ENABLED is true; once per address per month.
    from src.jobs.monthly_digest import monthly_digest_loop

    asyncio.create_task(
        monthly_digest_loop(),
        name="monthly-digest",
    )

    # Weekly Search Console report for the admin dashboard (src/gsc_report.py). Does
    # nothing until a Google account is connected or GSC_SERVICE_ACCOUNT_JSON is set.
    from src.gsc_report import weekly_loop as _gsc_weekly_loop

    asyncio.create_task(
        _gsc_weekly_loop(),
        name="gsc-report",
    )

    # GitHub App private-repo re-scan (daily loop over connected installations)
    asyncio.create_task(
        _app_rescan_loop(),
        name="app-rescan",
    )
    # The queued automatic catalog listings of just-claimed public tools
    asyncio.create_task(
        _auto_list_loop(),
        name="auto-list",
    )

    # Store feeds (daily re-read of each store's feed_url). Off by default.
    if getattr(_sched_settings, "store_feed_sync_enabled", False):
        asyncio.create_task(
            _store_feed_loop(),
            name="store-feeds",
        )

    # Catalog re-scan + growth (keep community_scans fresh + backfill the launch-corpus)
    if getattr(_sched_settings, "scheduler_catalog_rescan", True):
        asyncio.create_task(
            _catalog_rescan_loop(),
            name="catalog-rescan",
        )

    # Behavioral backfill: sandbox the catalog's long tail at low priority (only
    # ever takes a slot when one stays free for real scans). Gated inside the loop
    # on behavioral_backfill_enabled + scanner_behavioral_enabled.
    if getattr(_sched_settings, "behavioral_backfill_enabled", True):
        from src.jobs.behavioral_backfill import behavioral_backfill_loop
        asyncio.create_task(
            behavioral_backfill_loop(),
            name="behavioral-backfill",
        )
    # Weekly behavioral eval (sandbox fixtures + known-good corpus; alerts on regression)
    if getattr(_sched_settings, "behavioral_eval_enabled", True):
        asyncio.create_task(
            _behavioral_eval_loop(),
            name="behavioral-eval",
        )

    # IndexNow: send the queued tool-page URLs every few minutes (src/indexnow.py).
    # Only with INDEXNOW_KEY set and in production.
    from src import indexnow as _indexnow

    if _indexnow.is_active():
        asyncio.create_task(
            _indexnow.flush_loop(),
            name="indexnow-flush",
        )

    # MCP connector health: probe /mcp in both protocol eras (10 min) and watch the
    # client reject rate (15 min); emails the admin when /mcp breaks. On by default
    # when DEBUG is false (MCP_HEALTH_ENABLED overrides). Lock holder only.
    from src.jobs import mcp_health as _mcp_health

    if _mcp_health.enabled():
        if _mcp_probe_task is None or _mcp_probe_task.done():
            _mcp_probe_task = asyncio.create_task(
                _mcp_health.probe_loop(), name="mcp-health-probe",
            )
        if _mcp_reject_task is None or _mcp_reject_task.done():
            _mcp_reject_task = asyncio.create_task(
                _mcp_health.reject_loop(), name="mcp-health-rejects",
            )

    return _scheduler_task


def stop_scheduler() -> None:
    """Cancel the running scheduler task (if any)."""
    global _scheduler_task, _reply_monitor_task, _reply_drafter_task
    global _reply_poster_task
    global _starter_pack_task, _auto_follow_task, _security_scan_task
    global _api_health_task, _github_budget_task, _lock_refresh_task
    global _mcp_probe_task, _mcp_reject_task

    # Cancel the lock refresh first — its CancelledError handler releases the Redis key
    if _lock_refresh_task is not None and not _lock_refresh_task.done():
        _lock_refresh_task.cancel()
        logger.info("Scheduler lock refresh task cancelled")
    _lock_refresh_task = None

    if _scheduler_task is not None and not _scheduler_task.done():
        _scheduler_task.cancel()
        logger.info("Scheduler task cancelled")
    _scheduler_task = None

    if _reply_monitor_task is not None and not _reply_monitor_task.done():
        _reply_monitor_task.cancel()
        logger.info("Reply guy monitor task cancelled")
    _reply_monitor_task = None

    if _reply_drafter_task is not None and not _reply_drafter_task.done():
        _reply_drafter_task.cancel()
        logger.info("Reply guy drafter task cancelled")
    _reply_drafter_task = None

    if _reply_poster_task is not None and not _reply_poster_task.done():
        _reply_poster_task.cancel()
        logger.info("Reply guy poster task cancelled")
    _reply_poster_task = None

    if _starter_pack_task is not None and not _starter_pack_task.done():
        _starter_pack_task.cancel()
        logger.info("Bluesky starter pack task cancelled")
    _starter_pack_task = None

    if _auto_follow_task is not None and not _auto_follow_task.done():
        _auto_follow_task.cancel()
        logger.info("Auto-follow task cancelled")
    _auto_follow_task = None

    if _security_scan_task is not None and not _security_scan_task.done():
        _security_scan_task.cancel()
        logger.info("Security scan task cancelled")
    _security_scan_task = None

    if _api_health_task is not None and not _api_health_task.done():
        _api_health_task.cancel()
        logger.info("API health check task cancelled")
    _api_health_task = None

    if _github_budget_task is not None and not _github_budget_task.done():
        _github_budget_task.cancel()
        logger.info("GitHub budget probe task cancelled")
    _github_budget_task = None

    for _t in (_mcp_probe_task, _mcp_reject_task):
        if _t is not None and not _t.done():
            _t.cancel()
    _mcp_probe_task = _mcp_reject_task = None
