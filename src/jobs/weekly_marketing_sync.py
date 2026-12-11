"""Weekly marketing sync — Friday job that generates a progress digest.

Runs every Friday. Aggregates the week's activity (commits, scans,
partner replies, new features) into a digest that the marketing bot
uses to plan the following week's content.

Job 22 in the scheduler.
"""
from __future__ import annotations

import json
import logging
import os
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

logger = logging.getLogger(__name__)

DIGEST_PATH = Path("data/marketing_weekly_digest.json")


async def generate_weekly_digest() -> dict:
    """Generate a weekly progress digest for the marketing bot."""
    now = datetime.now(timezone.utc)
    week_ago = now - timedelta(days=7)

    digest: dict = {
        "generated_at": now.isoformat(),
        "period_start": week_ago.isoformat(),
        "period_end": now.isoformat(),
        "commits": [],
        "scan_stats": {},
        "partner_activity": [],
        "new_features": [],
        "pypi_packages": [],
        "social_posts": [],
        "key_metrics": {},
    }

    # 1. Recent commits (last 7 days)
    try:
        result = subprocess.run(
            ["git", "log", "--since=7 days ago", "--oneline", "--no-merges"],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode == 0:
            commits = [
                line.strip() for line in result.stdout.strip().split("\n")
                if line.strip()
            ]
            digest["commits"] = commits[:20]  # Cap at 20
            digest["key_metrics"]["commits_this_week"] = len(commits)
    except Exception:
        logger.warning("Could not fetch git log for weekly digest")

    # 2. Scan stats (if report exists)
    scan_report = Path("data/openclaw_scan_report_full.json")
    if scan_report.exists():
        try:
            data = json.loads(scan_report.read_text())
            summary = data.get("summary", {})
            digest["scan_stats"] = {
                "repos_scanned": summary.get("successfully_scanned", 0),
                "total_findings": summary.get("total_findings", 0),
                "critical": summary.get("critical_findings", 0),
                "average_score": summary.get("average_trust_score", 0),
            }
        except Exception:
            pass

    # 3. Gateway metrics (from Redis)
    try:
        from src.api.trust_gateway_router import _get_metric
        digest["key_metrics"]["gateway_checks"] = await _get_metric("checks:total")
        digest["key_metrics"]["gateway_allowed"] = await _get_metric("decisions:allowed")
        digest["key_metrics"]["gateway_blocked"] = await _get_metric("decisions:blocked")
    except Exception:
        pass

    # 4. Reply guy stats
    try:
        import sqlalchemy as sa

        from src.database import async_session
        from src.models import ReplyOpportunity

        async with async_session() as db:
            result = await db.execute(
                sa.select(sa.func.count()).where(
                    ReplyOpportunity.status == "posted",
                    ReplyOpportunity.posted_at >= week_ago,
                )
            )
            digest["key_metrics"]["replies_posted_this_week"] = result.scalar() or 0
    except Exception:
        pass

    # 5. PyPI download stats
    try:
        import httpx
        for pkg in ["agentgraph-trust", "agentgraph-agt", "open-agent-trust",
                     "agentgraph-pydantic", "agentgraph-bridge-langchain"]:
            try:
                async with httpx.AsyncClient(timeout=10) as client:
                    resp = await client.get(
                        f"https://pypistats.org/api/packages/{pkg}/recent"
                    )
                    if resp.status_code == 200:
                        data = resp.json().get("data", {})
                        digest["pypi_packages"].append({
                            "name": pkg,
                            "downloads_last_week": data.get("last_week", 0),
                            "downloads_last_month": data.get("last_month", 0),
                        })
            except Exception:
                pass
    except Exception:
        pass

    # 6. GitHub discussion activity (A2A, insumer threads)
    try:
        gh_query = (
            'query={repository(owner:"a2aproject",name:"A2A")'
            "{discussions(last:10,orderBy:{field:UPDATED_AT,direction:DESC})"
            "{nodes{number,title,comments{totalCount},updatedAt}}}}"
        )
        result = subprocess.run(
            ["gh", "api", "graphql", "-f", gh_query],
            capture_output=True, text=True, timeout=15,
        )
        if result.returncode == 0:
            import json as _json
            gh_data = _json.loads(result.stdout)
            repo_data = gh_data.get("data", {}).get("repository", {})
            discussions = repo_data.get("discussions", {}).get("nodes", [])
            # Only include discussions we're involved in
            our_discussions = [d for d in discussions if d.get("number") in (1720, 1672, 1734)]
            digest["partner_activity"] = [
                {
                    "thread": f"A2A #{d['number']}",
                    "title": d["title"][:80],
                    "comments": d["comments"]["totalCount"],
                    "updated": d["updatedAt"],
                }
                for d in our_discussions
            ]
    except Exception:
        pass

    # 7. New entity imports this week
    try:
        import sqlalchemy as sa

        from src.database import async_session
        from src.models import Entity

        async with async_session() as db:
            result = await db.execute(
                sa.select(sa.func.count()).where(
                    Entity.created_at >= week_ago,
                )
            )
            digest["key_metrics"]["new_entities_this_week"] = result.scalar() or 0
    except Exception:
        pass

    # 8. Strategic context note (written by Claude Code sessions via Redis)
    try:
        from src.redis_client import get_redis
        r = get_redis()
        context = await r.get("marketing:strategic_context")
        if context:
            digest["strategic_context"] = (
                context.decode() if isinstance(context, bytes) else context
            )
    except Exception:
        # Fallback: local file (for dev environments)
        context_path = Path("data/marketing_strategic_context.md")
        if context_path.exists():
            digest["strategic_context"] = context_path.read_text()

    # 9. Summarize for content engine
    commit_count = digest["key_metrics"].get("commits_this_week", 0)
    scan_count = digest["scan_stats"].get("repos_scanned", 0)
    findings = digest["scan_stats"].get("total_findings", 0)

    digest["content_suggestions"] = []
    if scan_count > 0:
        digest["content_suggestions"].append(
            f"Security scan data: {scan_count} repos scanned, "
            f"{findings} findings. Use in posts."
        )
    if commit_count > 10:
        digest["content_suggestions"].append(
            f"High development velocity: {commit_count} commits this week."
        )
    # Flag hot partner threads
    for activity in digest.get("partner_activity", []):
        if activity.get("comments", 0) > 5:
            digest["content_suggestions"].append(
                f"Active partner thread: {activity['thread']} — "
                f"{activity['comments']} comments. Consider referencing."
            )
    # Flag PyPI traction
    for pkg in digest.get("pypi_packages", []):
        if pkg.get("downloads_last_week", 0) > 50:
            digest["content_suggestions"].append(
                f"PyPI traction: {pkg['name']} — "
                f"{pkg['downloads_last_week']} downloads last week."
            )

    # Write digest
    DIGEST_PATH.parent.mkdir(parents=True, exist_ok=True)
    # Temp file + os.replace: a reader never sees a half-written digest.
    fd, tmp = tempfile.mkstemp(dir=DIGEST_PATH.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(json.dumps(digest, indent=2))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, DIGEST_PATH)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    logger.info("Weekly marketing digest generated: %s", DIGEST_PATH)

    return digest
