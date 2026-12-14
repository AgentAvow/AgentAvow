"""Connections and App-made claims from before the stricter GitHub App connect
reconnect once (migration t47), and a stored private result shows only beside a
verified claim (src/api/account_claims_router.py)."""
from __future__ import annotations

import importlib.util
import uuid
from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select, text

from src.api.auth_service import create_access_token
from src.database import get_db
from src.main import app
from src.models import (
    Entity,
    EntityType,
    GitHubAppInstallation,
    PrivateScanResult,
    RepoClaim,
)

_T47 = Path(__file__).resolve().parents[1] / "migrations" / "versions" / \
    "t47_github_app_reconnect.py"


def _t47():
    spec = importlib.util.spec_from_file_location("t47_github_app_reconnect", _T47)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest_asyncio.fixture
async def client(db):
    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


async def _person(db) -> Entity:
    eid = uuid.uuid4()
    e = Entity(id=eid, type=EntityType.HUMAN, display_name="P",
               email=f"ghre-{eid.hex[:8]}@example.com", email_verified=True,
               did_web=f"did:web:agentgraph.co:users:{eid}")
    db.add(e)
    await db.flush()
    return e


def _auth(e: Entity) -> dict:
    return {"Authorization": f"Bearer {create_access_token(e.id, 'human')}"}


def _claim(e: Entity, owner: str, repo: str, proof: str | None, status="verified",
           private=True) -> RepoClaim:
    return RepoClaim(id=uuid.uuid4(), entity_id=e.id, owner=owner, repo=repo,
                     full_name=f"{owner}/{repo}", status=status, verify_code="v",
                     proof_method=proof, is_private=private, verified_at=func.now())


def _result(e: Entity, owner: str, repo: str, source="app") -> PrivateScanResult:
    return PrivateScanResult(entity_id=e.id, owner=owner, repo=repo,
                             full_name=f"{owner}/{repo}", trust_score=77, grade="B",
                             result_json={"trust_score": 77}, source=source)


async def _status(db, c: RepoClaim) -> str:
    return (await db.execute(text("SELECT status FROM repo_claims WHERE id = :i"),
                             {"i": c.id})).scalar_one()


@pytest.mark.asyncio
async def test_t47_sends_app_claims_back_to_pending_and_revokes_connections(db):
    me, other = await _person(db), await _person(db)
    db.add(GitHubAppInstallation(id=uuid.uuid4(), entity_id=me.id, installation_id="1",
                                 account_login="Acme", account_type="Organization"))
    on_install = _claim(me, "acme", "a", None)        # NULL proof, installation's account
    marked_app = _claim(me, "elsewhere", "b", "app")   # recorded App proof
    by_result = _claim(me, "solo", "c", None)          # NULL proof, App-sourced result
    by_topic = _claim(me, "acme", "d", "topic")        # topic proof: untouched
    by_token = _claim(me, "solo", "e", "token")        # token proof: untouched
    unrelated = _claim(me, "free", "f", None, private=False)  # no App trace: untouched
    others = _claim(other, "acme", "g", None)          # other account, no install
    db.add_all([on_install, marked_app, by_result, by_topic, by_token, unrelated, others])
    db.add(_result(me, "solo", "c"))
    await db.flush()
    claims_before = (await db.execute(text("SELECT count(*) FROM repo_claims"))).scalar_one()
    results_before = (await db.execute(
        text("SELECT count(*) FROM private_scan_results"))).scalar_one()

    mod = _t47()
    await db.execute(text(mod.APP_CLAIMS_TO_PENDING))
    await db.execute(text(mod.REVOKE_INSTALLATIONS))

    for c in (on_install, marked_app, by_result):
        assert await _status(db, c) == "pending", c.full_name
    for c in (by_topic, by_token, unrelated, others):
        assert await _status(db, c) == "verified", c.full_name
    live = (await db.execute(text(
        "SELECT count(*) FROM github_app_installations WHERE revoked_at IS NULL"
    ))).scalar_one()
    assert live == 0
    # Nothing deleted.
    assert (await db.execute(text("SELECT count(*) FROM repo_claims"))).scalar_one() \
        == claims_before
    assert (await db.execute(text("SELECT count(*) FROM private_scan_results"))
            ).scalar_one() == results_before


@pytest.mark.asyncio
async def test_t47_downgrade_is_a_no_op():
    assert _t47().downgrade() is None


@pytest.mark.asyncio
async def test_private_result_shows_only_for_a_verified_claim(client, db):
    me = await _person(db)
    claim = _claim(me, "acme", "secret", "app", status="pending")
    db.add(claim)
    db.add(_result(me, "acme", "secret"))
    await db.flush()

    rows = (await client.get("/api/v1/account/claims", headers=_auth(me))).json()["claims"]
    (row,) = [r for r in rows if r["full_name"] == "acme/secret"]
    assert row["scanned"] is False and row["score"] is None and row["grade"] is None
    r = await client.get("/api/v1/account/private-report/acme/secret", headers=_auth(me))
    assert r.status_code == 404
    r = await client.post("/api/v1/account/private-report/acme/secret/publish",
                          headers=_auth(me))
    assert r.status_code == 404

    # Verified again (as reconnecting and claiming through the App does): shown.
    from src.jobs.app_scan import _ensure_verified_claim

    await _ensure_verified_claim(db, me.id, "acme", "secret", "acme/secret", is_private=True)
    fresh = (await db.execute(select(RepoClaim).where(RepoClaim.id == claim.id))).scalar_one()
    await db.refresh(fresh)
    assert fresh.status == "verified" and fresh.proof_method == "app"
    rows = (await client.get("/api/v1/account/claims", headers=_auth(me))).json()["claims"]
    (row,) = [r for r in rows if r["full_name"] == "acme/secret"]
    assert row["scanned"] is True and row["score"] == 77
    r = await client.get("/api/v1/account/private-report/acme/secret", headers=_auth(me))
    assert r.status_code == 200 and r.json()["trust_score"] == 77
