"""A GitHub token proves ownership of a repo only when its user has push or admin
access to it (the ``permissions`` object GitHub returns for the authenticated user).
Read access proves nothing, and missing permissions are refused. Package claims that
link back to a repo (declared-repo, provenance) inherit this, since they need a
verified claim on that repo."""
from __future__ import annotations

import logging
import uuid

import httpx
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from src.api import account_claims_router as cr
from src.api.auth_service import create_access_token
from src.database import get_db
from src.main import app
from src.models import Entity, EntityType, RepoClaim

TOKEN = "ghp_testtoken_never_logged_0123456789"
READ_ONLY = {"admin": False, "maintain": False, "push": False, "triage": False, "pull": True}


def _github(status: int = 200, body=None, seen: list | None = None):
    """Patch httpx.AsyncClient so GitHub answers ``body`` for the repo request."""
    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request)
        return httpx.Response(status, json=body)

    real = httpx.AsyncClient

    class _Client(real):
        def __init__(self, *a, **kw):
            kw["transport"] = httpx.MockTransport(handler)
            super().__init__(*a, **kw)

    return _Client


def _repo(perms) -> dict:
    body = {"full_name": "someone/public-repo", "private": False}
    if perms is not ...:
        body["permissions"] = perms
    return body


@pytest.mark.asyncio
@pytest.mark.parametrize("status,body,ok", [
    (200, _repo(READ_ONLY), False),                              # read-only: refused
    (200, _repo({**READ_ONLY, "triage": True}), False),
    (200, _repo({**READ_ONLY, "push": True}), True),             # push: accepted
    (200, _repo({**READ_ONLY, "admin": True}), True),            # admin: accepted
    (200, _repo({**READ_ONLY, "maintain": True, "push": True}), True),
    (200, _repo(...), False),                                    # no permissions
    (200, _repo(None), False),
    (200, _repo({}), False),
    (200, _repo({"push": "true", "admin": 1}), False),           # not real booleans
    (200, ["not", "an", "object"], False),
    (404, {"message": "Not Found"}, False),
    (403, {"message": "Forbidden"}, False),
])
async def test_token_needs_push_or_admin(monkeypatch, caplog, status, body, ok):
    seen: list[httpx.Request] = []
    monkeypatch.setattr(httpx, "AsyncClient", _github(status, body, seen))
    caplog.set_level(logging.DEBUG)
    assert await cr._token_can_write_repo("someone", "public-repo", TOKEN) is ok
    assert seen[0].url.path == "/repos/someone/public-repo"
    assert seen[0].headers["Authorization"] == f"Bearer {TOKEN}"
    assert TOKEN not in caplog.text


@pytest.mark.asyncio
async def test_network_error_is_refused(monkeypatch):
    def boom(request):
        raise httpx.ConnectError("down")

    real = httpx.AsyncClient

    class _Client(real):
        def __init__(self, *a, **kw):
            kw["transport"] = httpx.MockTransport(boom)
            super().__init__(*a, **kw)

    monkeypatch.setattr(httpx, "AsyncClient", _Client)
    assert await cr._token_can_write_repo("o", "r", TOKEN) is False


# ── through the claim routes, and the declared-repo path on top ──────────────


@pytest_asyncio.fixture
async def client(db):
    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


@pytest.fixture(autouse=True)
def _no_catalog_scan(monkeypatch):
    async def _noop(owner, repo):
        return None

    monkeypatch.setattr(cr, "_scan_into_catalog", _noop)


async def _person(db) -> tuple[Entity, dict]:
    eid = uuid.uuid4()
    e = Entity(id=eid, type=EntityType.HUMAN, display_name="P",
               email=f"p-{eid.hex[:8]}@example.com", email_verified=True,
               did_web=f"did:web:agentgraph.co:users:{eid}")
    db.add(e)
    await db.flush()
    return e, {"Authorization": f"Bearer {create_access_token(e.id, 'human')}"}


def _write_check(ok: bool):
    async def _check(owner, repo, token):
        assert token == TOKEN
        return ok
    return _check


@pytest.mark.asyncio
@pytest.mark.parametrize("ok", [False, True])
async def test_create_and_verify_use_the_write_check(client, db, monkeypatch, ok):
    monkeypatch.setattr(cr, "_token_can_write_repo", _write_check(ok))
    me, auth = await _person(db)
    r = await client.post("/api/v1/account/claims", headers=auth,
                          json={"surface": "github", "owner": "someone",
                                "repo": "public-repo", "token": TOKEN})
    assert r.status_code == 201, r.text
    assert r.json()["status"] == ("verified" if ok else "pending")
    claim_id = r.json()["id"]
    if not ok:
        r = await client.post(f"/api/v1/account/claims/{claim_id}/verify", headers=auth,
                              json={"token": TOKEN})
        assert r.status_code == 200 and r.json()["verified"] is False
        assert TOKEN not in r.text
    claim = await db.get(RepoClaim, uuid.UUID(claim_id))
    assert claim.status == ("verified" if ok else "pending")
    assert claim.proof_method == ("token" if ok else None)


@pytest.mark.asyncio
@pytest.mark.parametrize("ok", [False, True])
async def test_declared_repo_inherits_the_write_check(client, db, monkeypatch, ok):
    """A package naming the repo is granted only when the repo claim itself held up."""
    monkeypatch.setattr(cr, "_token_can_write_repo", _write_check(ok))

    async def declared(surface, name):
        return "someone/public-repo"

    async def no_provenance(surface, name):
        return None

    monkeypatch.setattr(cr, "_declared_repo", declared)
    monkeypatch.setattr(cr, "_provenance_repo", no_provenance)
    me, auth = await _person(db)
    r = await client.post("/api/v1/account/claims", headers=auth,
                          json={"surface": "github", "owner": "someone",
                                "repo": "public-repo", "token": TOKEN})
    assert r.status_code == 201
    granted, method = await cr._package_grant(db, me.id, "npm", "some-pkg")
    assert (granted, method) == ((True, "declared-repo") if ok else (False, None))
