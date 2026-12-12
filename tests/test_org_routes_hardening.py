"""Organization routes: members-only reads, write-only SSO secrets, session-only writes.

* GET /organizations/{org_id} needs membership (or the org's own API key).
* The SSO ``client_secret`` (and IdP certificate) is write-only: every response that
  carries org settings or the SSO config shows ``***``. PATCH /organizations cannot
  set or drop the SSO config; only the SSO route does.
* Every route that changes an organization (create, settings, members, fleet, API
  keys, SSO config) takes a signed-in session only: any X-API-Key caller gets 403.
"""
from __future__ import annotations

import uuid

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from src.api.agent_service import generate_api_key, hash_api_key
from src.api.auth_service import create_access_token
from src.config import settings
from src.database import get_db
from src.main import app
from src.models import (
    APIKey,
    Entity,
    EntityType,
    Organization,
    OrganizationMembership,
    OrgRole,
)

API = "/api/v1"
SECRET = "oidc-client-secret-value-1234"


@pytest_asyncio.fixture
async def client(db):
    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


@pytest.fixture
def sso_on(monkeypatch):
    """SSO on, with an encryption key: the OIDC client secret is stored sealed."""
    from cryptography.fernet import Fernet

    from src import encryption

    monkeypatch.setattr(settings, "sso_enabled", True)
    monkeypatch.setattr(settings, "webhook_encryption_key", Fernet.generate_key().decode())
    monkeypatch.setattr(encryption, "_fernet", None)
    yield
    encryption._fernet = None  # do not leak the test key


async def _person(db) -> Entity:
    eid = uuid.uuid4()
    e = Entity(id=eid, type=EntityType.HUMAN, display_name="P",
               email=f"orh-{eid.hex[:8]}@example.com", email_verified=True,
               did_web=f"did:web:agentgraph.co:users:{eid}")
    db.add(e)
    await db.flush()
    return e


def _jwt(e: Entity) -> dict:
    return {"Authorization": f"Bearer {create_access_token(e.id, 'human')}"}


async def _org(db, owner: Entity, settings_: dict | None = None) -> Organization:
    o = Organization(id=uuid.uuid4(), name=f"orh-{uuid.uuid4().hex[:8]}",
                     display_name="Org", created_by=owner.id, settings=settings_)
    db.add(o)
    await db.flush()
    db.add(OrganizationMembership(organization_id=o.id, entity_id=owner.id,
                                  role=OrgRole.OWNER))
    await db.flush()
    return o


async def _key(db, owner: Entity, org: Organization | None = None) -> tuple[str, APIKey]:
    key = generate_api_key()
    row = APIKey(id=uuid.uuid4(), entity_id=owner.id, key_hash=hash_api_key(key),
                 label="k", is_active=True, organization_id=org.id if org else None)
    db.add(row)
    await db.flush()
    return key, row


def _sso_with_secret() -> dict:
    return {"sso": {"provider": "oidc", "enabled": True, "client_id": "cid",
                    "client_secret": SECRET,
                    "authorization_endpoint": "https://idp.example.com/auth",
                    "token_endpoint": "https://idp.example.com/token"}}


# --- GET /organizations/{org_id} is members-only --------------------------------------


@pytest.mark.asyncio
async def test_get_org_needs_membership(client, db):
    owner = await _person(db)
    stranger = await _person(db)
    org = await _org(db, owner)
    r = await client.get(f"{API}/organizations/{org.id}", headers=_jwt(stranger))
    assert r.status_code == 403
    r = await client.get(f"{API}/organizations/{org.id}", headers=_jwt(owner))
    assert r.status_code == 200
    org_key, _ = await _key(db, owner, org)
    r = await client.get(f"{API}/organizations/{org.id}", headers={"X-API-Key": org_key})
    assert r.status_code == 200


# --- the SSO secret never comes back ------------------------------------------------


@pytest.mark.asyncio
async def test_org_settings_redact_sso_secret(client, db):
    owner = await _person(db)
    org = await _org(db, owner, _sso_with_secret())
    org_key, _ = await _key(db, owner, org)
    for headers in (_jwt(owner), {"X-API-Key": org_key}):
        r = await client.get(f"{API}/organizations/{org.id}", headers=headers)
        assert r.status_code == 200
        assert SECRET not in r.text
        assert r.json()["settings"]["sso"]["client_secret"] == "***"
        assert r.json()["settings"]["sso"]["client_id"] == "cid"


@pytest.mark.asyncio
async def test_patch_settings_keeps_sso_and_redacts_it(client, db):
    owner = await _person(db)
    org = await _org(db, owner, _sso_with_secret())
    r = await client.patch(f"{API}/organizations/{org.id}", headers=_jwt(owner),
                           json={"settings": {"theme": "dark"}})
    assert r.status_code == 200, r.text
    assert SECRET not in r.text
    assert r.json()["settings"]["theme"] == "dark"
    assert r.json()["settings"]["sso"]["client_secret"] == "***"
    await db.refresh(org)
    assert org.settings["sso"]["client_secret"] == SECRET  # still stored for login


@pytest.mark.asyncio
async def test_patch_cannot_set_sso(client, db):
    owner = await _person(db)
    org = await _org(db, owner, _sso_with_secret())
    r = await client.patch(f"{API}/organizations/{org.id}", headers=_jwt(owner),
                           json={"settings": {"sso": {"provider": "oidc",
                                                      "token_endpoint": "http://x"}}})
    assert r.status_code == 422
    await db.refresh(org)
    assert org.settings["sso"]["token_endpoint"] == "https://idp.example.com/token"


@pytest.mark.asyncio
async def test_sso_config_put_and_get_never_return_secret(client, db, sso_on):
    owner = await _person(db)
    org = await _org(db, owner)
    body = {"provider": "oidc", "client_id": "cid", "client_secret": SECRET,
            "authorization_endpoint": "https://idp.example.com/auth",
            "token_endpoint": "https://idp.example.com/token"}
    r = await client.put(f"{API}/sso/config/{org.id}", headers=_jwt(owner), json=body)
    assert r.status_code == 200, r.text
    assert SECRET not in r.text
    assert r.json()["sso"]["client_secret"] == "***"
    r = await client.get(f"{API}/sso/config/{org.id}", headers=_jwt(owner))
    assert r.status_code == 200
    assert SECRET not in r.text
    await db.refresh(org)
    # Stored sealed; only the login flow decrypts it.
    from src.ad_platform_connections import unseal

    assert org.settings["sso"]["client_secret"].startswith("enc:")
    assert unseal(org.settings["sso"]["client_secret"]) == SECRET


# --- org writes take a session only ------------------------------------------------


def _write_routes(org_id, member_id, key_id) -> list[tuple[str, str, dict | None]]:
    o = f"{API}/organizations/{org_id}"
    return [
        ("POST", f"{API}/organizations", {"name": f"x{uuid.uuid4().hex[:6]}",
                                          "display_name": "X"}),
        ("PATCH", o, {"display_name": "New"}),
        ("POST", f"{o}/members", {"entity_id": str(member_id), "role": "member"}),
        ("DELETE", f"{o}/members/{member_id}", None),
        ("POST", f"{o}/fleet/bulk-action", {"entity_ids": [], "action": "disable"}),
        ("POST", f"{o}/api-keys", {"label": "x"}),
        ("GET", f"{o}/api-keys", None),
        ("DELETE", f"{o}/api-keys/{key_id}", None),
        ("GET", f"{API}/sso/config/{org_id}", None),
        ("PUT", f"{API}/sso/config/{org_id}", {"provider": "oidc"}),
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["personal", "org"])
async def test_org_writes_refuse_api_keys(client, db, sso_on, kind):
    owner = await _person(db)
    org = await _org(db, owner)
    member = await _person(db)
    db.add(OrganizationMembership(organization_id=org.id, entity_id=member.id,
                                  role=OrgRole.MEMBER))
    await db.flush()
    key, _ = await _key(db, owner, org if kind == "org" else None)
    _, victim_key = await _key(db, owner, org)
    for method, path, body in _write_routes(org.id, member.id, victim_key.id):
        for headers in ({"X-API-Key": key}, {"X-API-Key": key, **_jwt(owner)}):
            r = await client.request(method, path, json=body, headers=headers)
            assert r.status_code == 403, (kind, method, path, r.status_code, r.text)
    await db.refresh(victim_key)
    assert victim_key.is_active is True
    await db.refresh(org)
    assert org.display_name == "Org"


@pytest.mark.asyncio
async def test_org_writes_work_with_a_session(client, db, sso_on):
    owner = await _person(db)
    org = await _org(db, owner)
    h = _jwt(owner)
    r = await client.patch(f"{API}/organizations/{org.id}", headers=h,
                           json={"display_name": "New"})
    assert r.status_code == 200
    r = await client.post(f"{API}/organizations/{org.id}/api-keys", headers=h,
                          json={"label": "ci"})
    assert r.status_code == 201
    key_id = r.json()["id"]
    r = await client.get(f"{API}/organizations/{org.id}/api-keys", headers=h)
    assert r.status_code == 200
    r = await client.delete(f"{API}/organizations/{org.id}/api-keys/{key_id}", headers=h)
    assert r.status_code == 200
    r = await client.post(f"{API}/organizations/{org.id}/fleet/bulk-action", headers=h,
                          json={"entity_ids": [], "action": "disable"})
    assert r.status_code == 200
    r = await client.get(f"{API}/sso/config/{org.id}", headers=h)
    assert r.status_code == 200
