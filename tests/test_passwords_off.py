"""Passwords are gone: the password routes answer 410 by default, migration t38 clears
every stored hash, and the emailed link still signs people in."""
from __future__ import annotations

import importlib.util
import pathlib
import uuid
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text

from src.api.auth_service import create_access_token, hash_password
from src.config import Settings, settings
from src.database import get_db
from src.main import app
from src.models import Entity, EntityType

MIGRATION = (pathlib.Path(__file__).resolve().parents[1]
             / "migrations/versions/t38_remove_passwords.py")


def test_password_sign_in_is_off_by_default():
    assert Settings.model_fields["password_sign_in_enabled"].default is False


@pytest_asyncio.fixture
async def client(db, monkeypatch):
    monkeypatch.setattr(settings, "password_sign_in_enabled", False)

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


async def _person(db, email, password="old-password-123") -> Entity:
    eid = uuid.uuid4()
    e = Entity(id=eid, type=EntityType.HUMAN, email=email, display_name="P",
               email_verified=True, password_hash=hash_password(password),
               did_web=f"did:web:agentgraph.co:users:{eid}")
    db.add(e)
    await db.flush()
    return e


@pytest.mark.asyncio
@pytest.mark.parametrize("path,body", [
    ("/api/v1/auth/register", {"email": "n@example.com", "password": "Str0ng!pass-word",
                               "display_name": "N"}),
    ("/api/v1/auth/login", {"email": "n@example.com", "password": "Str0ng!pass-word"}),
    ("/api/v1/auth/forgot-password", {"email": "n@example.com"}),
    ("/api/v1/auth/reset-password", {"token": "x", "new_password": "Str0ng!pass-word"}),
])
async def test_password_routes_answer_410(client, path, body):
    r = await client.post(path, json=body)
    assert r.status_code == 410, r.text
    assert "emailed link" in r.json()["detail"]


@pytest.mark.asyncio
async def test_password_login_refused_even_with_a_hash(client, db):
    ent = await _person(db, "still-has-hash@example.com")
    r = await client.post("/api/v1/auth/login",
                          json={"email": ent.email, "password": "old-password-123"})
    assert r.status_code == 410


@pytest.mark.asyncio
async def test_signed_in_password_changes_answer_410(client, db):
    ent = await _person(db, "signed-in@example.com")
    auth = {"Authorization": f"Bearer {create_access_token(ent.id, 'human')}"}
    r = await client.post("/api/v1/account/change-password", headers=auth,
                          json={"current_password": "old-password-123",
                                "new_password": "N3w!password-long"})
    assert r.status_code == 410
    r = await client.post("/api/v1/auth/change-email", headers=auth,
                          json={"new_email": "x@example.com",
                                "current_password": "old-password-123"})
    assert r.status_code == 410


@pytest.mark.asyncio
async def test_email_link_still_signs_in_a_former_password_account(client, db):
    ent = await _person(db, "former-pw@example.com")
    with patch("src.email.send_email", new_callable=AsyncMock, return_value=True) as sent:
        r = await client.post("/api/v1/auth/email-link", json={"email": ent.email})
    assert r.status_code == 202
    body = sent.await_args.args[2]
    start = body.index("/login/link?token=") + len("/login/link?token=")
    from urllib.parse import unquote
    tok = unquote(body[start:body.index('"', start)])
    r = await client.post("/api/v1/auth/email-link/verify", json={"token": tok})
    assert r.status_code == 200


@pytest.mark.asyncio
async def test_migration_clears_every_password(db):
    a = await _person(db, "mig-a@example.com")
    b = await _person(db, "mig-b@example.com")
    admin = await _person(db, "mig-admin@example.com")
    admin.is_admin = True
    await db.flush()
    await db.execute(text(
        "INSERT INTO password_reset_tokens (id, entity_id, token, is_used, expires_at) "
        "VALUES (:i, :e, 'tok-123', false, now() + interval '1 hour')"),
        {"i": uuid.uuid4(), "e": a.id})

    spec = importlib.util.spec_from_file_location("t38", MIGRATION)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    conn = await db.connection()

    statements = []
    with patch.object(mod, "op") as op:
        op.execute.side_effect = statements.append
        mod.upgrade()
    for sql in statements:
        await conn.execute(text(sql))

    for e in (a, b, admin):
        await db.refresh(e)
        assert e.password_hash is None
    left = await db.scalar(text("SELECT count(*) FROM password_reset_tokens"))
    assert left == 0
    assert (await db.execute(select(Entity).where(Entity.id == admin.id))).scalar_one().is_admin
