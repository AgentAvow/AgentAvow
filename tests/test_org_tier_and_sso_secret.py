"""An organization's plan (tier) is set by platform admins only, and an OIDC client
secret is stored encrypted at rest.

* PATCH /organizations/{id} refuses ``tier`` (422); PUT /organizations/{id}/tier takes a
  full admin signed in on the dashboard and nobody else, an admin's own API key
  included.
* PUT /sso/config/{id} seals ``client_secret`` with the ad-platform ``seal`` (Fernet,
  ``enc:`` prefix), refuses to store it without a key (503), and only the OIDC login
  flow decrypts it. A plaintext secret stored before this change still works and is
  encrypted on the next write.
"""
from __future__ import annotations

import base64
import json
import uuid

import pytest
import pytest_asyncio
from cryptography.fernet import Fernet
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from src import encryption
from src.api import sso_router
from src.api.agent_service import generate_api_key, hash_api_key
from src.api.auth_service import create_access_token
from src.config import settings
from src.database import get_db
from src.main import app
from src.models import (
    APIKey,
    AuditLog,
    Entity,
    EntityType,
    Organization,
    OrganizationMembership,
    OrgRole,
)

API = "/api/v1"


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
    monkeypatch.setattr(settings, "sso_enabled", True)


@pytest.fixture
def enc_key(monkeypatch):
    monkeypatch.setattr(settings, "webhook_encryption_key", Fernet.generate_key().decode())
    monkeypatch.setattr(encryption, "_fernet", None)
    yield
    encryption._fernet = None  # do not leak the test key


async def _person(db, *, admin: bool = False) -> Entity:
    eid = uuid.uuid4()
    e = Entity(id=eid, type=EntityType.HUMAN, display_name="P",
               email=f"ots-{eid.hex[:8]}@example.com", email_verified=True,
               did_web=f"did:web:agentgraph.co:users:{eid}", is_admin=admin)
    db.add(e)
    await db.flush()
    return e


def _jwt(e: Entity) -> dict:
    return {"Authorization": f"Bearer {create_access_token(e.id, 'human')}"}


async def _org(db, owner: Entity, settings_: dict | None = None) -> Organization:
    o = Organization(id=uuid.uuid4(), name=f"ots-{uuid.uuid4().hex[:8]}",
                     display_name="Org", created_by=owner.id, settings=settings_ or {})
    db.add(o)
    await db.flush()
    db.add(OrganizationMembership(organization_id=o.id, entity_id=owner.id,
                                  role=OrgRole.OWNER))
    await db.flush()
    return o


async def _personal_key(db, owner: Entity) -> str:
    key = generate_api_key()
    db.add(APIKey(id=uuid.uuid4(), entity_id=owner.id, key_hash=hash_api_key(key),
                  label="default", is_active=True))
    await db.flush()
    return key


# --- tier -----------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_platform_admin_sets_tier_and_it_is_audited(client, db):
    owner = await _person(db)
    org = await _org(db, owner)
    admin = await _person(db, admin=True)  # not a member of the org
    r = await client.put(f"{API}/organizations/{org.id}/tier", json={"tier": "enterprise"},
                         headers=_jwt(admin))
    assert r.status_code == 200, r.text
    assert r.json()["tier"] == "enterprise"
    await db.refresh(org)
    assert org.tier == "enterprise"
    row = await db.scalar(select(AuditLog).where(
        AuditLog.action == "org.tier_change", AuditLog.resource_id == org.id))
    assert row is not None and row.entity_id == admin.id
    assert row.details == {"from": "free", "to": "enterprise"}


@pytest.mark.asyncio
async def test_tier_route_refuses_everyone_else(client, db):
    owner = await _person(db)
    org = await _org(db, owner)
    admin = await _person(db, admin=True)
    admin_key = await _personal_key(db, admin)
    path = f"{API}/organizations/{org.id}/tier"
    body = {"tier": "pro"}
    assert (await client.put(path, json=body)).status_code == 401
    assert (await client.put(path, json=body, headers=_jwt(owner))).status_code == 403
    # An admin's own key carries no admin power, with or without a session alongside.
    assert (await client.put(path, json=body,
                             headers={"X-API-Key": admin_key})).status_code == 403
    assert (await client.put(path, json=body,
                             headers={"X-API-Key": admin_key, **_jwt(admin)})
            ).status_code == 403
    await db.refresh(org)
    assert org.tier == "free"


@pytest.mark.asyncio
async def test_tier_route_validates(client, db):
    admin = await _person(db, admin=True)
    org = await _org(db, admin)
    r = await client.put(f"{API}/organizations/{org.id}/tier", json={"tier": "platinum"},
                         headers=_jwt(admin))
    assert r.status_code == 422
    r = await client.put(f"{API}/organizations/{uuid.uuid4()}/tier", json={"tier": "pro"},
                         headers=_jwt(admin))
    assert r.status_code == 404


@pytest.mark.asyncio
async def test_patch_with_tier_is_refused_even_for_an_admin_owner(client, db):
    admin = await _person(db, admin=True)
    org = await _org(db, admin)
    r = await client.patch(f"{API}/organizations/{org.id}", json={"tier": "pro"},
                           headers=_jwt(admin))
    assert r.status_code == 422
    assert "tier" in r.json()["detail"]
    await db.refresh(org)
    assert org.tier == "free"


# --- SSO client secret ----------------------------------------------------------------


def _oidc_body(secret: str | None = "s3cret-value") -> dict:
    body = {
        "provider": "oidc", "enabled": True,
        "authorization_endpoint": "https://idp.example.com/authorize",
        "token_endpoint": "https://idp.example.com/token",
        "client_id": "cid",
    }
    if secret is not None:
        body["client_secret"] = secret
    return body


@pytest.mark.asyncio
async def test_client_secret_is_encrypted_at_rest(client, db, sso_on, enc_key):
    owner = await _person(db)
    org = await _org(db, owner)
    r = await client.put(f"{API}/sso/config/{org.id}", json=_oidc_body(),
                         headers=_jwt(owner))
    assert r.status_code == 200, r.text
    assert r.json()["sso"]["client_secret"] == "***"
    await db.refresh(org)
    stored = org.settings["sso"]["client_secret"]
    assert stored.startswith("enc:")
    assert "s3cret-value" not in json.dumps(org.settings)
    # Reads stay redacted.
    r = await client.get(f"{API}/sso/config/{org.id}", headers=_jwt(owner))
    assert r.json()["sso"]["client_secret"] == "***"
    r = await client.get(f"{API}/organizations/{org.id}", headers=_jwt(owner))
    assert r.json()["settings"]["sso"]["client_secret"] == "***"


@pytest.mark.asyncio
async def test_no_key_means_no_secret_stored(client, db, sso_on, monkeypatch):
    monkeypatch.setattr(settings, "webhook_encryption_key", None)
    monkeypatch.setattr(encryption, "_fernet", None)
    owner = await _person(db)
    org = await _org(db, owner)
    r = await client.put(f"{API}/sso/config/{org.id}", json=_oidc_body(),
                         headers=_jwt(owner))
    assert r.status_code == 503
    await db.refresh(org)
    assert "sso" not in (org.settings or {})
    # A config without a secret needs no key.
    r = await client.put(f"{API}/sso/config/{org.id}", json=_oidc_body(None),
                         headers=_jwt(owner))
    assert r.status_code == 200


def test_login_config_unseals_only_the_copy(enc_key):
    from src.ad_platform_connections import seal

    stored = {"provider": "oidc", "client_secret": seal("plain-one")}
    out = sso_router._login_sso_config(stored)
    assert out["client_secret"] == "plain-one"
    assert stored["client_secret"].startswith("enc:")
    # Legacy plaintext (stored before encryption) is read as it is.
    assert sso_router._login_sso_config({"client_secret": "legacy"})["client_secret"] \
        == "legacy"
    assert "client_secret" not in sso_router._login_sso_config({"provider": "oidc"})


def test_login_config_with_the_wrong_key_is_503(enc_key, monkeypatch):
    from fastapi import HTTPException

    from src.ad_platform_connections import seal

    stored = {"client_secret": seal("x")}
    monkeypatch.setattr(settings, "webhook_encryption_key", Fernet.generate_key().decode())
    monkeypatch.setattr(encryption, "_fernet", None)
    with pytest.raises(HTTPException) as exc:
        sso_router._login_sso_config(stored)
    assert exc.value.status_code == 503


def _code(sub: str) -> str:
    info = {"sub": sub, "email": f"{sub}@company.com", "name": sub}
    return base64.b64encode(json.dumps(info).encode()).decode()


async def _callback(client, org_id) -> int:
    state = (await client.get(f"{API}/sso/oidc/login/{org_id}")).json()["state"]
    r = await client.get(f"{API}/sso/oidc/callback",
                         params={"code": _code(f"u-{uuid.uuid4().hex[:6]}"),
                                 "state": state, "org_id": str(org_id)})
    return r.status_code


@pytest.mark.asyncio
async def test_login_flow_gets_the_plaintext_secret(client, db, sso_on, enc_key,
                                                    monkeypatch):
    seen: list[dict] = []
    real = sso_router._oidc_handler.exchange_code

    def spy(code, sso_config):
        seen.append(dict(sso_config))
        return real(code, sso_config)

    monkeypatch.setattr(sso_router._oidc_handler, "exchange_code", spy)
    owner = await _person(db)
    org = await _org(db, owner)
    await client.put(f"{API}/sso/config/{org.id}", json=_oidc_body(), headers=_jwt(owner))
    assert await _callback(client, org.id) == 200
    assert seen[-1]["client_secret"] == "s3cret-value"
    await db.refresh(org)
    assert org.settings["sso"]["client_secret"].startswith("enc:")


@pytest.mark.asyncio
async def test_legacy_plaintext_secret_works_and_is_encrypted_on_next_write(
    client, db, sso_on, enc_key, monkeypatch,
):
    seen: list[dict] = []
    real = sso_router._oidc_handler.exchange_code

    def spy(code, sso_config):
        seen.append(dict(sso_config))
        return real(code, sso_config)

    monkeypatch.setattr(sso_router._oidc_handler, "exchange_code", spy)
    owner = await _person(db)
    legacy = {"sso": {**_oidc_body("old-plain"), "provider": "oidc"}}
    org = await _org(db, owner, legacy)
    assert await _callback(client, org.id) == 200
    assert seen[-1]["client_secret"] == "old-plain"
    r = await client.put(f"{API}/sso/config/{org.id}", json=_oidc_body("old-plain"),
                         headers=_jwt(owner))
    assert r.status_code == 200
    await db.refresh(org)
    assert org.settings["sso"]["client_secret"].startswith("enc:")
    assert "old-plain" not in json.dumps(org.settings)
    assert await _callback(client, org.id) == 200
    assert seen[-1]["client_secret"] == "old-plain"
