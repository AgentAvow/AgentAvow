"""Scheduled PRIVATE-repo scanning for connected GitHub App installations.

When an owner installs the AgentAvow GitHub App (see ``github_app_router.connect``),
the install itself is proof they control those repos. This module turns that
install into something that actually DOES work:

  1. mint a short-lived installation token (never persisted — GitHub rotates it),
  2. list the repos the installation can access (reusing ``_installation_repos``),
  3. scan each repo (capped, fail-open per-repo),
  4. upsert an owner-scoped ``PrivateScanResult`` (never public/catalog),
  5. ensure a VERIFIED ``RepoClaim`` for each repo — the App install IS the
     ownership proof, so no topic/token dance is needed. Every repo the
     installation covers is claimed this way, also one added to it later; a public
     one is then listed in the catalog, a private one's report stays private,
  6. fire grade-change alerts with the SAME rules as the watch re-scan loop
     (``src/jobs/scheduler.py``): a score drop, digest drift, a worse answer or a lost
     Certified mark → one ``watch_alert`` plus the ``grade_change`` webhook carrying
     every reason; a score rise, a better answer or a new Certified mark →
     ``watch_good_news`` (in-app, no webhook).

Fail-open throughout: a per-repo failure is swallowed so one bad repo can't sink
the whole installation, and token/list failures return an empty summary rather
than raising — this must never break the connect flow or a scheduler tick.

The caller owns the transaction: this function ``flush``es its writes but does
NOT ``commit`` (so it composes with a test's transactional session). Real callers
(the connect background task and the scheduler loop) wrap it in their own
``async_session()`` and commit.
"""
from __future__ import annotations

import logging
import secrets

logger = logging.getLogger(__name__)

# Per-install repo cap — a heavy org install shouldn't scan hundreds of repos in
# one tick and drain the GitHub budget. Matches the ~25 the task calls for.
_MAX_REPOS_PER_INSTALL = 25

# Score-change thresholds (mirror _run_watch_rescan's +/-5 band).
_CHANGE_THRESHOLD = 5


async def scan_installation(db, installation) -> dict:
    """Scan every repo a connected GitHub App installation can access, store each
    result, verify-claim each repo, and fire grade-change alerts.

    ``db``           an ``AsyncSession`` owned by the caller (NOT committed here).
    ``installation`` a ``GitHubAppInstallation`` row (needs ``installation_id`` +
                     ``entity_id`` loaded).

    Returns a small summary dict. Fail-open — never raises for a scan/network
    failure.
    """
    from src.api.github_app_router import _installation_repos
    from src.github_auth import mint_installation_token

    entity_id = installation.entity_id
    inst_id = installation.installation_id
    summary: dict = {
        "installation_id": inst_id,
        "entity_id": str(entity_id),
        "scanned": 0,
        "failed": 0,
        "alerts": 0,
        "repos": [],
        # Repos claimed automatically on this pass, and the ids of the PUBLIC ones'
        # claims, for the caller to list (``list_claimed``) after it commits.
        "claimed": [],
        "to_list": [],
    }

    # Mint a token for THIS installation (fail-open — no token, nothing to do).
    try:
        token = await mint_installation_token(inst_id)
    except Exception:
        logger.warning(
            "app_scan: could not mint token for installation %s", inst_id, exc_info=True
        )
        summary["error"] = "token_mint_failed"
        return summary

    # List the repos this installation can access (reuses the app router query).
    try:
        repos = await _installation_repos(inst_id)
    except Exception:
        logger.warning(
            "app_scan: could not list repos for installation %s", inst_id, exc_info=True
        )
        summary["error"] = "repo_list_failed"
        return summary

    from sqlalchemy import func as safunc
    from sqlalchemy import select

    from src.api.account_claims_router import opted_out
    from src.models import RepoClaim

    # Only an installation on the owner's OWN account claims new repos on this pass:
    # that account is proven by its numeric id at connect and stays theirs. An
    # organization's admin rights can change after connect, so its repos are claimed
    # only at connect (with fresh proof) or by hand (/claim-repo).
    claims_here = (installation.account_type or "") == "User"
    # Repos whose claim the owner removed: not claimed (or scanned) again until the
    # owner claims them by hand.
    removed = await opted_out(db, entity_id)

    for r in repos[:_MAX_REPOS_PER_INSTALL]:
        full_name = (r or {}).get("full_name")
        if not full_name or "/" not in full_name:
            continue
        owner, repo = full_name.split("/", 1)
        # GitHub's current visibility, on every pass: a repo made private since is
        # recorded as private (and its public listing withdrawn).
        is_private = bool(r.get("private", False))
        repo_id = r.get("id") if isinstance(r.get("id"), int) else None
        # A claim typed in another case is still that repo's claim.
        held = {(s, st) for s, st in (await db.execute(
            select(RepoClaim.surface, RepoClaim.status).where(
                RepoClaim.entity_id == entity_id,
                safunc.lower(RepoClaim.owner) == owner.lower(),
                safunc.lower(RepoClaim.repo) == repo.lower(),
            )
        )).all()}
        if not any(st == "verified" for _s, st in held):
            # Installing the App on a repo proves admin access to it, so a repo on the
            # owner's own installation is claimed automatically (owner decision
            # 12-15), also one added to it since connect. Like connect: a pending
            # GitHub claim is verified, a repo with no claim gets one, and a pending
            # skill claim is never verified with App proof.
            if not claims_here:
                continue
            if ("github", "pending") not in held and (
                    held or removed.covers(full_name, repo_id)):
                continue
            try:
                # A savepoint per claim: one that fails rolls back alone.
                async with db.begin_nested():
                    new_id = await _ensure_verified_claim(
                        db, entity_id, owner, repo, full_name, is_private=is_private,
                        from_github=True, github_repo_id=repo_id,
                    )
            except Exception:
                summary["failed"] += 1
                logger.warning("app_scan: auto-claim failed for %s", full_name, exc_info=True)
                continue
            summary["claimed"].append(full_name)
            # A PUBLIC repo queued for its one catalog listing, run after the caller
            # commits (auto_list_claim re-checks and never lists a private one).
            if new_id is not None:
                summary["to_list"].append(new_id)
        try:
            fired = await _scan_and_store(db, entity_id, owner, repo, full_name, token,
                                          is_private=is_private, github_repo_id=repo_id)
            summary["scanned"] += 1
            summary["alerts"] += fired
            summary["repos"].append(full_name)
        except Exception:
            summary["failed"] += 1
            logger.warning("app_scan: repo scan failed for %s", full_name, exc_info=True)

    return summary


async def list_claimed(summary: dict) -> int:
    """List the public repos ``scan_installation`` just claimed (``to_list``) in the
    catalog, at most ``AUTO_LIST_INLINE`` of them; the rest stay queued for
    ``drain_auto_list``. Call AFTER committing its session: each listing re-reads its
    claim in a session of its own. Never lists a private repo. Returns how many are
    in the catalog."""
    from src.api.account_claims_router import AUTO_LIST_INLINE, auto_list_claim

    listed = 0
    for claim_id in (summary.get("to_list") or [])[:AUTO_LIST_INLINE]:
        if await auto_list_claim(claim_id):
            listed += 1
    return listed


async def scan_one_repo(db, installation_id: str, entity_id, owner: str, repo: str) -> int:
    """Scan a SINGLE claimed repo (the per-repo claim flow) — mint a token, scan,
    store the result, refresh the verified claim, and fire alerts. Fail-open."""
    from src.github_auth import mint_installation_token

    try:
        token = await mint_installation_token(installation_id)
    except Exception:
        logger.warning("scan_one_repo: token mint failed for %s", installation_id)
        return 0
    try:
        # _scan_and_store writes inside a savepoint: a store that fails rolls back
        # whole, so the caller's commit can never keep a half-written result.
        return await _scan_and_store(db, entity_id, owner, repo, f"{owner}/{repo}", token)
    except Exception:
        logger.warning("scan_one_repo failed for %s/%s", owner, repo, exc_info=True)
        return 0


async def _scan_and_store(db, entity_id, owner: str, repo: str, full_name: str, token: str,
                          *, is_private: bool | None = None,
                          github_repo_id: int | None = None) -> int:
    """Scan one repo, upsert its PrivateScanResult, ensure a verified RepoClaim,
    and fire grade-change notifications. Returns the number of alerts fired (0/1).
    ``is_private`` / ``github_repo_id``: GitHub's current answer, when the caller
    has it, recorded on the claim.

    Any DB writes are flushed (not committed) — the caller owns the transaction.
    """
    from src.api.public_scan_router import _grade_from_score, _scan_result_to_dict
    from src.scanner.scan import scan_repo

    # Scan with the installation token (private-repo capable). The token is the
    # owner's own App grant and the result is stored owner-scoped (never public), so
    # a repo GitHub marks private is scanned here: without allow_private the scanner
    # reads it as not found (#699), and no private App scan ever stored a result.
    result = await scan_repo(full_name, token=token, allow_private=True)
    if getattr(result, "error", None):
        raise RuntimeError(result.error)

    data = _scan_result_to_dict(result)
    new_score = data.get("trust_score")
    grade = _grade_from_score(new_score) if new_score is not None else None

    # Every write in one savepoint, opened only after the (slow) scan: a store that
    # fails part-way rolls back whole, so the caller's commit can't keep a
    # half-written result, and no transaction is held open while the scan runs.
    async with db.begin_nested():
        return await _store_scan(db, entity_id, owner, repo, full_name, data, new_score,
                                 grade, is_private=is_private,
                                 github_repo_id=github_repo_id)


async def _store_scan(db, entity_id, owner: str, repo: str, full_name: str, data: dict,
                      new_score, grade, *, is_private: bool | None = None,
                      github_repo_id: int | None = None) -> int:
    """The write half of :func:`_scan_and_store`; runs inside its savepoint."""
    from sqlalchemy import func as safunc
    from sqlalchemy import select

    from src.models import PrivateScanResult

    # --- Upsert the owner-scoped PrivateScanResult ---------------------------
    # GitHub names are case-insensitive: a result stored under another spelling is
    # the same repo's (prefer an exact match if both somehow exist).
    stored = (
        await db.execute(
            select(PrivateScanResult).where(
                PrivateScanResult.entity_id == entity_id,
                safunc.lower(PrivateScanResult.owner) == owner.lower(),
                safunc.lower(PrivateScanResult.repo) == repo.lower(),
            )
        )
    ).scalars().all()
    existing = min(stored, key=lambda p: (p.owner, p.repo) != (owner, repo), default=None)

    prev_score = existing.trust_score if existing is not None else None
    old_json = existing.result_json if existing is not None else None
    last_decision = existing.last_decision if existing is not None else None
    last_certified = existing.last_certified if existing is not None else None

    if existing is not None:
        row = existing
        existing.prev_score = prev_score
        existing.trust_score = new_score
        existing.grade = grade
        existing.result_json = data
        existing.source = "app"
        existing.scanned_at = safunc.now()
    else:
        row = PrivateScanResult(
            entity_id=entity_id,
            owner=owner,
            repo=repo,
            full_name=full_name,
            trust_score=new_score,
            grade=grade,
            result_json=data,
            prev_score=None,
            source="app",
        )
        db.add(row)
    await db.flush()

    # --- Ensure a VERIFIED RepoClaim (the App install IS the ownership proof) -
    await _ensure_verified_claim(db, entity_id, owner, repo, full_name, is_private=is_private,
                                 github_repo_id=github_repo_id)

    # --- Fire grade-change alerts (same rules as _run_watch_rescan) -----------
    fired, answer = await _maybe_notify(
        db, entity_id, owner, repo, full_name, prev_score, new_score, old_json, data,
        last_decision=last_decision, last_certified=last_certified,
    )
    # The answer baseline moves every re-scan (a first scan seeds it silently).
    row.last_decision = answer.decision_baseline
    row.last_certified = answer.certified_baseline
    await db.flush()
    return fired


async def _ensure_verified_claim(
    db, entity_id, owner: str, repo: str, full_name: str, is_private: bool | None = None,
    *, from_github: bool = False, github_repo_id: int | None = None,
):
    """Ensure a verified RepoClaim exists for (entity, owner, repo). Idempotent —
    if one already exists it's just marked verified; otherwise a verified claim is
    created. The App install proves ownership, so no topic/token check is needed.

    Returns the claim's id when this call queued its one automatic catalog listing
    (its FIRST verification, of a repo GitHub just reported PUBLIC; see
    ``mark_for_auto_list``), else None, so the caller can run ``auto_list_claim``
    once its transaction commits. A private repo is never queued.

    ``is_private`` (when provided) is recorded authoritatively — it drives the
    publish-to-search affordance. Passed whenever the caller has GitHub's current
    answer (the App paths and the daily pass); None keeps the stored flag. A claim
    that turns private here has its public catalog row withdrawn, unless its owner
    published the private report on purpose. ``github_repo_id`` (when provided) is
    stored too: a removed claim's opt-out follows the repo through a rename.

    ``from_github`` says the names were just read from an installation's repo list
    (GitHub's own spelling) and that list proved access right now: an existing claim
    takes GitHub's case for owner/repo/full_name (so its scan result, stored under
    that name, lines up with it) and its ``verified_at`` restarts, which is when My
    Tools starts waiting for the scan."""
    from sqlalchemy import func as safunc
    from sqlalchemy import select

    from src.models import RepoClaim

    # GitHub names are case-insensitive, and a claim typed by hand may differ in case
    # from the App's repo list: match without case so an existing (e.g. pending) claim
    # is upgraded rather than duplicated. Prefer the github surface and an exact match
    # when several rows qualify (a repo and an OpenClaw skill can share coordinates).
    candidates = (
        await db.execute(
            select(RepoClaim).where(
                RepoClaim.entity_id == entity_id,
                RepoClaim.surface.in_(("github", "openclaw")),
                safunc.lower(RepoClaim.owner) == owner.lower(),
                safunc.lower(RepoClaim.repo) == repo.lower(),
            )
        )
    ).scalars().all()
    claim = min(
        candidates,
        key=lambda c: (c.surface != "github", (c.owner, c.repo) != (owner, repo)),
        default=None,
    )

    # A claim that becomes verified here auto-watches its tool (public only, outside the
    # free watch limit), as every other proof path does. Only on the change to verified:
    # re-scans of an already-verified claim never re-add a watch the owner removed.
    from src.api.account_claims_router import (
        _ensure_watch,
        mark_for_auto_list,
        withdraw_public_listing,
    )

    if claim is not None:
        changed = newly_verified = False
        first = claim.status != "verified" and claim.verified_at is None
        went_private = is_private is True and not claim.is_private
        if github_repo_id is not None and claim.github_repo_id != github_repo_id:
            claim.github_repo_id = github_repo_id
            changed = True
        if claim.status != "verified":
            claim.status = "verified"
            claim.verified_at = safunc.now()
            claim.proof_method = "app"
            changed = newly_verified = True
        elif from_github:
            claim.verified_at = safunc.now()
            changed = True
        if (
            from_github
            and (claim.owner, claim.repo) != (owner, repo)
            # Another row already holds GitHub's exact spelling: leave this one be
            # rather than collide on the unique key.
            and not any(c is not claim and c.surface == claim.surface
                        and (c.owner, c.repo) == (owner, repo) for c in candidates)
        ):
            claim.owner, claim.repo, claim.full_name = owner, repo, full_name
            changed = True
        if is_private is not None and bool(claim.is_private) != bool(is_private):
            claim.is_private = bool(is_private)
            changed = True
        # Queued only when GitHub just said the repo is public (a stored flag may be
        # stale), and only on the claim's first verification.
        queued = newly_verified and is_private is False and mark_for_auto_list(claim, first)
        if changed or queued:
            await db.flush()
        if went_private:
            # Public → private: its public catalog row goes, unless the owner made
            # the private report public on purpose.
            await withdraw_public_listing(db, entity_id, owner, repo)
        # Only when this call knows the visibility: a stored is_private may be stale.
        if newly_verified and is_private is not None:
            await _ensure_watch(db, entity_id, claim.surface or "github", owner, repo,
                                bool(is_private))
        return claim.id if queued else None

    new_claim = RepoClaim(
        entity_id=entity_id,
        surface="github",
        owner=owner,
        repo=repo,
        full_name=full_name,
        status="verified",
        proof_method="app",
        verify_code=secrets.token_hex(8),  # NOT NULL — unused for App-proof claims
        is_private=bool(is_private) if is_private is not None else False,
        verified_at=safunc.now(),
        github_repo_id=github_repo_id,
    )
    queued = is_private is False and mark_for_auto_list(new_claim, True)
    db.add(new_claim)
    await db.flush()
    # Only when the visibility is known: a repo that might be private is never watched.
    if is_private is not None:
        await _ensure_watch(db, entity_id, "github", owner, repo, bool(is_private))
    return new_claim.id if queued else None


async def _maybe_notify(
    db, entity_id, owner: str, repo: str, full_name: str,
    prev_score, new_score, old_json, new_json,
    last_decision: str | None = None, last_certified: bool | None = None,
):
    """Compare the new scan to the previous one and alert with the watch loop's rules
    (``src/jobs/scheduler.py``): a score drop, signed-definition (tool-manifest) drift,
    a worse answer or a lost Certified mark send ONE ``watch_alert`` naming every
    reason, plus the ``grade_change`` webhook (``triggers[]``, ``reasons[]``,
    ``old_decision``, ``old_certified_mark``) to the owner's alert webhook. A score
    rise, a better answer or a newly earned mark send ``watch_good_news`` (in-app,
    never the webhook).

    Returns ``(alerts fired: 0 or 1, AnswerChange)``; the caller stores the
    AnswerChange baseline. No stored answer yet (a first scan, or a row from before
    the columns) sets the baseline silently.
    """
    from datetime import datetime, timezone

    from src.api.notification_router import create_notification
    from src.jobs.scheduler import (
        AnswerChange,
        _answer_phrase,
        _watch_decision,
        _watcher_hook,
        alert_extra_reasons,
        alert_triggers,
        grade_change_payload,
        w_decision_phrase,
    )

    dropped = (
        prev_score is not None and new_score is not None
        and new_score < prev_score - _CHANGE_THRESHOLD
    )
    improved = (
        prev_score is not None and new_score is not None
        and new_score > prev_score + _CHANGE_THRESHOLD
    )
    # A private repo has no sandbox block: the answer is decide() over the scan.
    decision = _watch_decision(new_json, None)
    answer = AnswerChange(last_decision, last_certified, decision)

    if dropped or improved or answer.moved:
        # A planned catalog re-score holds back score-change alerts (the formula moved,
        # not the repo), and answer moves with them. Definition drift below still alerts.
        from src.jobs.watch_alert_hold import score_alerts_held

        if await score_alerts_held():
            dropped = improved = False
            answer.absorb()
            from src.jobs.scheduler import count_watch_alert

            await count_watch_alert(["held"], "private")

    old_digest = (old_json or {}).get("tool_manifest_digest") if old_json else None
    new_digest = (new_json or {}).get("tool_manifest_digest")
    drift = bool(old_digest and new_digest and old_digest != new_digest)

    old_phrase = _answer_phrase(last_decision, last_certified)
    triggers = alert_triggers(dropped, drift, answer)
    answer_alert = answer.worse or answer.certified_lost
    ref = full_name
    try:
        if triggers:
            from src.jobs.scheduler import count_watch_alert

            await count_watch_alert([c for c, _ in triggers], "private")
            reason = triggers[0][1]
            title = f"{owner}/{repo} — {reason}"
            body = (
                f"A private repo you connected changed: {reason}"
                + (f" ({prev_score} -> {new_score})" if dropped else "")
                + alert_extra_reasons(triggers)
                + (f" (was: {old_phrase})" if answer_alert else "")
                + f". Now: {w_decision_phrase(decision)}."
                + " Review it before your agents keep using it."
            )
            await create_notification(
                db, entity_id, "watch_alert", title, body, reference_id=ref,
            )
            # Webhook alert delivery, the same body as a watched tool's grade_change.
            try:
                hook = await _watcher_hook(db, entity_id)
                if hook is not None:
                    from src.api.account_webhook_router import deliver_to_hook

                    hook.last_status = await deliver_to_hook(hook, grade_change_payload(
                        owner, repo, prev_score, new_score, reason, triggers, decision,
                        last_decision, last_certified))
                    hook.last_delivery_at = datetime.now(timezone.utc)
            except Exception:
                logger.debug("app_scan: webhook alert delivery failed for %s", full_name)
            return 1, answer
        if improved or answer.better or answer.certified_gained:
            from src.jobs.scheduler import count_watch_alert

            await count_watch_alert(["good_news"], "private")
            answer_up = answer.better or answer.certified_gained
            if improved:
                title = f"{owner}/{repo} — score improved 🎉"
                body = (
                    f"Good news: a private repo you connected improved "
                    f"({prev_score} → {new_score}/100). "
                    + (f"Was: {old_phrase}. " if answer_up else "")
                    + f"Now: {w_decision_phrase(decision)}."
                )
            else:
                what = "answer improved" if answer.better else "earned the Certified mark"
                title = f"{owner}/{repo} — {what} 🎉"
                body = (
                    f"Good news: a private repo you connected improved. Was: {old_phrase}. "
                    f"Now: {w_decision_phrase(decision)}."
                )
            await create_notification(
                db, entity_id, "watch_good_news", title, body, reference_id=ref,
            )
            return 1, answer
    except Exception:
        logger.warning(
            "app_scan: notification failed for %s", full_name, exc_info=True
        )
    return 0, answer


__all__ = ["scan_installation", "scan_one_repo"]
