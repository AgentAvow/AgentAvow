"""Passwords over bcrypt's 72-byte limit get a clear error, never a 500.

bcrypt 5 raises ValueError for a password longer than 72 bytes (UTF-8) on both
hash and verify. New passwords (register, reset, change) are refused with a
422 and "Password is too long: at most 72 bytes"; a login or current-password
check with one is a wrong password (401).
"""
from __future__ import annotations

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from pydantic import ValidationError
from sqlalchemy import select

from src.api import auth_service, schemas
from src.api.auth_service import (
    MAX_PASSWORD_BYTES,
    PASSWORD_TOO_LONG_MESSAGE,
    PasswordTooLongError,
    hash_password,
    password_too_long,
    verify_password,
)
from src.database import get_db
from src.main import app
from src.models import PasswordResetToken


@pytest_asyncio.fixture
async def client(db):
    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


REGISTER_URL = "/api/v1/auth/register"
LOGIN_URL = "/api/v1/auth/login"

USER = {
    "email": "longpw@example.com",
    "password": "Str0ngP@ss",
    "display_name": "LongPw",
}

# "€" is one character and three UTF-8 bytes.
EXACT_72_BYTES = "Aa1" + "€" * 23  # 26 characters, 72 bytes
OVER_72_BYTES = "Aa1" + "€" * 24  # 27 characters, 75 bytes
ASCII_73 = "Aa1" + "x" * 70  # 73 characters, 73 bytes


def test_fixture_lengths():
    assert len(EXACT_72_BYTES.encode("utf-8")) == MAX_PASSWORD_BYTES == 72
    assert len(EXACT_72_BYTES) == 26
    assert len(OVER_72_BYTES.encode("utf-8")) == 75
    assert len(OVER_72_BYTES) < 72  # under any character limit


# --- Service layer ---


def test_password_too_long_counts_bytes():
    assert not password_too_long(EXACT_72_BYTES)
    assert password_too_long(OVER_72_BYTES)
    assert password_too_long(ASCII_73)
    assert not password_too_long("x" * 72)


def test_hash_password_refuses_over_long():
    with pytest.raises(PasswordTooLongError, match="at most 72 bytes"):
        hash_password(OVER_72_BYTES)


def test_hash_and_verify_72_byte_multibyte():
    hashed = hash_password(EXACT_72_BYTES)
    assert verify_password(EXACT_72_BYTES, hashed)
    assert not verify_password("Aa1" + "€" * 22, hashed)


def test_verify_over_long_is_false_after_same_bcrypt_work(monkeypatch):
    hashed = hash_password("Str0ngP@ss")
    real = auth_service._pwd_hasher
    calls: list[str] = []

    class Spy:
        def verify(self, plain, h):
            calls.append(plain)
            return real.verify(plain, h)

    monkeypatch.setattr(auth_service, "_pwd_hasher", Spy())
    assert verify_password(OVER_72_BYTES, hashed) is False
    # One bcrypt check ran, against a dummy, never the over-long input.
    assert len(calls) == 1
    assert calls[0] != OVER_72_BYTES


def test_verify_over_long_with_72_byte_prefix_of_real_password():
    # bcrypt 4 truncated silently; an over-long input that starts with the
    # real password must still not match.
    hashed = hash_password(EXACT_72_BYTES)
    assert verify_password(EXACT_72_BYTES + "!", hashed) is False


def test_verify_treats_hasher_value_error_as_no_match(monkeypatch):
    class Boom:
        def verify(self, plain, h):
            raise ValueError("password cannot be longer than 72 bytes")

    monkeypatch.setattr(auth_service, "_pwd_hasher", Boom())
    assert verify_password("Str0ngP@ss", "$2b$04$whatever") is False


def test_verify_treats_unknown_stored_hash_as_no_match(monkeypatch):
    from pwdlib.exceptions import UnknownHashError

    class Boom:
        def verify(self, plain, h):
            raise UnknownHashError(h)

    monkeypatch.setattr(auth_service, "_pwd_hasher", Boom())
    assert verify_password("Str0ngP@ss", "not-a-known-hash") is False


# --- Schemas ---


def test_register_schema_refuses_over_72_bytes():
    with pytest.raises(ValidationError) as exc:
        schemas.RegisterRequest(
            email="a@example.com", password=OVER_72_BYTES, display_name="A",
        )
    assert PASSWORD_TOO_LONG_MESSAGE in str(exc.value)


def test_register_schema_accepts_72_bytes():
    req = schemas.RegisterRequest(
        email="a@example.com", password=EXACT_72_BYTES, display_name="A",
    )
    assert req.password == EXACT_72_BYTES


def test_reset_schema_refuses_over_72_bytes():
    with pytest.raises(ValidationError) as exc:
        schemas.ResetPasswordRequest(token="t", new_password=ASCII_73)
    assert PASSWORD_TOO_LONG_MESSAGE in str(exc.value)


# --- API ---


def _detail_text(resp) -> str:
    return str(resp.json()["detail"])


async def _register_and_login(client: AsyncClient, user: dict = USER) -> str:
    resp = await client.post(REGISTER_URL, json=user)
    assert resp.status_code == 201, resp.text
    resp = await client.post(
        LOGIN_URL, json={"email": user["email"], "password": user["password"]},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


@pytest.mark.asyncio
async def test_login_over_long_password_is_401(client: AsyncClient):
    await _register_and_login(client)
    wrong = await client.post(
        LOGIN_URL, json={"email": USER["email"], "password": "Wr0ngPassw0rd"},
    )
    too_long = await client.post(
        LOGIN_URL, json={"email": USER["email"], "password": "A" * 500},
    )
    assert wrong.status_code == 401
    assert too_long.status_code == 401
    # Same body apart from the per-request ids.
    per_request = {"request_id", "trace_id"}

    def _body(r):
        return {k: v for k, v in r.json().items() if k not in per_request}

    assert _body(too_long) == _body(wrong)


@pytest.mark.asyncio
async def test_login_over_long_password_unknown_email_is_401(client: AsyncClient):
    resp = await client.post(
        LOGIN_URL, json={"email": "nobody@example.com", "password": OVER_72_BYTES},
    )
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_register_over_72_bytes_is_422(client: AsyncClient):
    resp = await client.post(
        REGISTER_URL,
        json={**USER, "email": "multi@example.com", "password": OVER_72_BYTES},
    )
    assert resp.status_code == 422
    assert PASSWORD_TOO_LONG_MESSAGE in _detail_text(resp)


@pytest.mark.asyncio
async def test_register_and_login_with_72_byte_multibyte(client: AsyncClient):
    user = {**USER, "email": "edge72@example.com", "password": EXACT_72_BYTES}
    await _register_and_login(client, user)


@pytest.mark.asyncio
async def test_register_hash_layer_catch_is_422(client: AsyncClient, monkeypatch):
    # If the schema check were ever bypassed, the hash layer still answers 422.
    monkeypatch.setattr(schemas, "password_too_long", lambda _p: False)
    resp = await client.post(
        REGISTER_URL,
        json={**USER, "email": "bypass@example.com", "password": OVER_72_BYTES},
    )
    assert resp.status_code == 422
    assert PASSWORD_TOO_LONG_MESSAGE in _detail_text(resp)


async def _reset_token(client: AsyncClient, db) -> str:
    resp = await client.post(
        "/api/v1/auth/forgot-password", json={"email": USER["email"]},
    )
    assert resp.status_code == 200
    result = await db.execute(
        select(PasswordResetToken)
        .where(PasswordResetToken.is_used.is_(False))
        .order_by(PasswordResetToken.created_at.desc())
        .limit(1)
    )
    return result.scalar_one().token


@pytest.mark.asyncio
async def test_reset_over_72_bytes_is_422(client: AsyncClient, db):
    await _register_and_login(client)
    token = await _reset_token(client, db)
    resp = await client.post(
        "/api/v1/auth/reset-password",
        json={"token": token, "new_password": OVER_72_BYTES},
    )
    assert resp.status_code == 422
    assert PASSWORD_TOO_LONG_MESSAGE in _detail_text(resp)


@pytest.mark.asyncio
async def test_reset_hash_layer_catch_is_422(client: AsyncClient, db, monkeypatch):
    await _register_and_login(client)
    token = await _reset_token(client, db)
    monkeypatch.setattr(schemas, "password_too_long", lambda _p: False)
    resp = await client.post(
        "/api/v1/auth/reset-password",
        json={"token": token, "new_password": OVER_72_BYTES},
    )
    assert resp.status_code == 422
    assert PASSWORD_TOO_LONG_MESSAGE in _detail_text(resp)


@pytest.mark.asyncio
async def test_change_password_new_over_72_bytes_is_422(client: AsyncClient):
    token = await _register_and_login(client)
    resp = await client.post(
        "/api/v1/account/change-password",
        json={"current_password": USER["password"], "new_password": OVER_72_BYTES},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 422
    assert PASSWORD_TOO_LONG_MESSAGE in _detail_text(resp)


@pytest.mark.asyncio
async def test_change_password_hash_layer_catch_is_422(
    client: AsyncClient, monkeypatch,
):
    token = await _register_and_login(client)
    monkeypatch.setattr(schemas, "password_too_long", lambda _p: False)
    resp = await client.post(
        "/api/v1/account/change-password",
        json={"current_password": USER["password"], "new_password": OVER_72_BYTES},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 422
    assert PASSWORD_TOO_LONG_MESSAGE in _detail_text(resp)


@pytest.mark.asyncio
async def test_change_password_current_over_long_is_401(client: AsyncClient):
    token = await _register_and_login(client)
    resp = await client.post(
        "/api/v1/account/change-password",
        json={"current_password": "A" * 200, "new_password": "NewStr0ngP@ss"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_change_email_current_over_long_is_401(client: AsyncClient):
    token = await _register_and_login(client)
    resp = await client.post(
        "/api/v1/auth/change-email",
        json={"new_email": "other@example.com", "current_password": "A" * 200},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 401
