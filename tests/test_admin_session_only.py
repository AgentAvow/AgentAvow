"""Admin routes take a dashboard sign-in only; org API keys act as their org.

* Every route behind ``require_admin`` / ``require_admin_or_viewer`` answers 403 to an
  X-API-Key caller, an admin's own personal key included, with or without a session
  token alongside it. The dashboard (Bearer JWT) still works.
* Inline "admins may also..." checks go through ``has_admin_power``, which is False for
  a key: an admin's key acts as an ordinary account.
* An org API key is a read-only service principal for its own organization: the GET
  endpoints under /organizations/{org_id} accept it; any other route refuses it, so it
  never acts as the admin (or anyone) who created it.
* A personal key keeps working for ordinary use (watches, /auth/me).
"""
from __future__ import annotations

import ast
import uuid
from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from src.api.agent_service import generate_api_key, hash_api_key
from src.api.auth_service import create_access_token
from src.api.deps import _mark_auth, has_admin_power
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


@pytest_asyncio.fixture
async def client(db):
    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


async def _person(db, *, admin: bool = False, viewer: bool = False) -> Entity:
    eid = uuid.uuid4()
    e = Entity(id=eid, type=EntityType.HUMAN, display_name="P",
               email=f"aso-{eid.hex[:8]}@example.com", email_verified=True,
               did_web=f"did:web:agentgraph.co:users:{eid}", is_admin=admin,
               is_admin_viewer=viewer)
    db.add(e)
    await db.flush()
    return e


def _jwt(e: Entity) -> dict:
    return {"Authorization": f"Bearer {create_access_token(e.id, 'human')}"}


async def _org(db, owner: Entity) -> Organization:
    o = Organization(id=uuid.uuid4(), name=f"aso-{uuid.uuid4().hex[:8]}",
                     display_name="Org", created_by=owner.id)
    db.add(o)
    await db.flush()
    db.add(OrganizationMembership(organization_id=o.id, entity_id=owner.id,
                                  role=OrgRole.OWNER))
    await db.flush()
    return o


async def _key(db, owner: Entity, org: Organization | None = None) -> str:
    key = generate_api_key()
    db.add(APIKey(id=uuid.uuid4(), entity_id=owner.id, key_hash=hash_api_key(key),
                  label="org" if org else "default", is_active=True,
                  organization_id=org.id if org else None))
    await db.flush()
    return key


def _admin_routes(target_id: uuid.UUID) -> list[tuple[str, str]]:
    return [
        ("GET", f"{API}/admin/stats"),
        ("GET", f"{API}/admin/access"),
        ("GET", f"{API}/admin/metrics"),
        ("GET", f"{API}/moderation/stats"),
        ("PATCH", f"{API}/admin/entities/{target_id}/promote"),
    ]


# --- admin routes refuse every API key ----------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["personal", "org"])
async def test_admin_api_keys_get_403_on_admin_routes(client, db, kind):
    admin = await _person(db, admin=True)
    target = await _person(db)
    org = await _org(db, admin) if kind == "org" else None
    key = await _key(db, admin, org)
    for method, path in _admin_routes(target.id):
        r = await client.request(method, path, headers={"X-API-Key": key})
        assert r.status_code == 403, (kind, method, path, r.text)
        # A valid session token alongside the key does not unlock it either.
        r = await client.request(method, path, headers={"X-API-Key": key, **_jwt(admin)})
        assert r.status_code == 403, (kind, method, path, r.text)
    await db.refresh(target)
    assert target.is_admin is False


@pytest.mark.asyncio
async def test_viewer_personal_key_gets_403_on_viewer_route(client, db):
    viewer = await _person(db, viewer=True)
    key = await _key(db, viewer)
    r = await client.get(f"{API}/admin/metrics", headers={"X-API-Key": key})
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_dashboard_jwt_still_works_on_admin_routes(client, db):
    admin = await _person(db, admin=True)
    target = await _person(db)
    for path in (f"{API}/admin/stats", f"{API}/admin/access", f"{API}/moderation/stats"):
        r = await client.get(path, headers=_jwt(admin))
        assert r.status_code == 200, (path, r.text)
    r = await client.patch(f"{API}/admin/entities/{target.id}/promote",
                           headers=_jwt(admin))
    assert r.status_code == 200, r.text
    await db.refresh(target)
    assert target.is_admin is True


@pytest.mark.asyncio
async def test_same_admin_key_then_session_in_one_db_session(client, db):
    """The auth mark is rewritten on every request: a key request does not leave a
    stale mark that blocks the next session request on the same Entity instance."""
    admin = await _person(db, admin=True)
    key = await _key(db, admin)
    assert (await client.get(f"{API}/admin/access",
                             headers={"X-API-Key": key})).status_code == 403
    assert (await client.get(f"{API}/admin/access",
                             headers=_jwt(admin))).status_code == 200


def test_has_admin_power_is_session_only():
    admin = Entity(id=uuid.uuid4(), type=EntityType.HUMAN, display_name="A",
                   is_admin=True)
    assert has_admin_power(admin) is True  # never marked: an internal caller
    _mark_auth(admin, via_api_key=True)
    assert has_admin_power(admin) is False
    _mark_auth(admin, via_api_key=False)
    assert has_admin_power(admin) is True
    plain = Entity(id=uuid.uuid4(), type=EntityType.HUMAN, display_name="B",
                   is_admin=False)
    assert has_admin_power(plain) is False


# --- personal keys keep ordinary use --------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("admin", [False, True])
async def test_personal_key_still_works_for_ordinary_routes(client, db, admin):
    person = await _person(db, admin=admin)
    key = await _key(db, person)
    r = await client.get(f"{API}/watches", headers={"X-API-Key": key})
    assert r.status_code == 200, r.text
    r = await client.get(f"{API}/auth/me", headers={"X-API-Key": key})
    assert r.status_code == 200, r.text
    assert r.json()["id"] == str(person.id)


# --- org keys act as their org, read-only -------------------------------------------


@pytest.mark.asyncio
async def test_org_key_reads_its_own_org(client, db):
    admin = await _person(db, admin=True)
    org = await _org(db, admin)
    key = await _key(db, admin, org)
    h = {"X-API-Key": key}
    for sub in ("", "/members", "/fleet", "/stats", "/usage", "/compliance",
                "/audit-export"):
        r = await client.get(f"{API}/organizations/{org.id}{sub}", headers=h)
        assert r.status_code == 200, (sub, r.text)


@pytest.mark.asyncio
async def test_org_key_keeps_reading_after_creator_leaves(client, db):
    """The key is the org's, not the creator's: membership of the creator is not what
    lets it read."""
    owner = await _person(db)
    org = await _org(db, owner)
    key = await _key(db, owner, org)
    other = await _person(db)
    other_org = await _org(db, other)
    membership = await db.scalar(select(OrganizationMembership).where(
        OrganizationMembership.organization_id == org.id,
        OrganizationMembership.entity_id == owner.id))
    await db.delete(membership)
    await db.flush()
    r = await client.get(f"{API}/organizations/{org.id}/stats", headers={"X-API-Key": key})
    assert r.status_code == 200
    # Another org's endpoints refuse it.
    r = await client.get(f"{API}/organizations/{other_org.id}/stats",
                         headers={"X-API-Key": key})
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_org_key_never_acts_as_its_creator(client, db):
    admin = await _person(db, admin=True)
    org = await _org(db, admin)
    key = await _key(db, admin, org)
    h = {"X-API-Key": key}
    refused = [
        ("GET", f"{API}/auth/me"),
        ("GET", f"{API}/watches"),
        ("GET", f"{API}/account/api-keys"),
        ("GET", f"{API}/organizations/{org.id}/api-keys"),
        ("POST", f"{API}/organizations/{org.id}/api-keys"),
        ("PATCH", f"{API}/organizations/{org.id}"),
        ("POST", f"{API}/organizations/{org.id}/fleet/bulk-action"),
    ]
    for method, path in refused:
        body = {} if method != "GET" else None
        if path.endswith("bulk-action"):
            body = {"entity_ids": [], "action": "disable"}
        r = await client.request(method, path, json=body, headers=h)
        assert r.status_code == 403, (method, path, r.status_code, r.text)


# --- guard: no direct is_admin read on the caller -----------------------------------

# Dependencies that hand a route the authenticated caller. A parameter filled by one of
# these is the caller, whatever the parameter is called.
_CALLER_DEPS = frozenset({
    "get_current_entity", "get_optional_entity", "get_optional_current_entity",
    "get_session_entity", "require_admin_session", "require_not_quarantined",
    "get_org_caller",
})
_ADMIN_FLAGS = frozenset({"is_admin", "is_admin_viewer"})
# Attributes of a caller parameter that are themselves the caller: get_org_caller
# hands the route an OrgCaller whose ``entity`` is the person.
_CALLER_WRAPPER_ATTRS = frozenset({"entity"})


def _caller_ref(node: ast.AST, callers: set[str]) -> str | None:
    """``x`` or ``x.entity`` for a caller parameter ``x``, else None."""
    if isinstance(node, ast.Name) and node.id in callers:
        return node.id
    if (isinstance(node, ast.Attribute) and node.attr in _CALLER_WRAPPER_ATTRS
            and isinstance(node.value, ast.Name) and node.value.id in callers):
        return f"{node.value.id}.{node.attr}"
    return None


def _depends_on_caller(node: ast.AST | None) -> bool:
    """True when ``node`` (a default or annotation) contains Depends(<caller dep>)."""
    if node is None:
        return False
    for sub in ast.walk(node):
        if (isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name)
                and sub.func.id == "Depends" and sub.args):
            target = sub.args[0]
            name = (target.id if isinstance(target, ast.Name)
                    else target.attr if isinstance(target, ast.Attribute) else None)
            if name in _CALLER_DEPS:
                return True
    return False


def _caller_params(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    args = fn.args
    positional = args.posonlyargs + args.args
    defaults = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)
    pairs = list(zip(positional, defaults)) + list(zip(args.kwonlyargs, args.kw_defaults))
    return {a.arg for a, d in pairs
            if _depends_on_caller(d) or _depends_on_caller(a.annotation)}


def _caller_admin_reads(source: str) -> list[tuple[int, str]]:
    hits = []
    for fn in ast.walk(ast.parse(source)):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        callers = _caller_params(fn)
        if not callers:
            continue
        for node in ast.walk(fn):
            if isinstance(node, ast.Attribute) and node.attr in _ADMIN_FLAGS:
                ref = _caller_ref(node.value, callers)
                if ref is not None:
                    hits.append((node.lineno, f"{ref}.{node.attr}"))
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                  and node.func.id == "getattr" and len(node.args) >= 2
                  and isinstance(node.args[1], ast.Constant)
                  and node.args[1].value in _ADMIN_FLAGS):
                ref = _caller_ref(node.args[0], callers)
                if ref is not None:
                    hits.append((node.lineno, f"getattr({ref}, {node.args[1].value!r})"))
    return hits


def test_guard_catches_any_parameter_name():
    src = (
        "async def a(who: Entity = Depends(get_current_entity)):\n"
        "    return who.is_admin\n"
        "async def b(x: Annotated[Entity, Depends(deps.get_optional_entity)]):\n"
        "    return getattr(x, 'is_admin_viewer', False)\n"
        "async def c(e: Entity = Depends(get_session_entity)):\n"
        "    return has_admin_power(e)\n"
        "async def d(target: Entity):\n"
        "    return target.is_admin\n"
        "async def e(caller: OrgCaller = Depends(get_org_caller)):\n"
        "    return caller.entity.is_admin\n"
        "async def f(c: OrgCaller = Depends(deps.get_org_caller)):\n"
        "    return getattr(c.entity, 'is_admin_viewer', False)\n"
        "async def g(caller: OrgCaller = Depends(get_org_caller)):\n"
        "    return caller.entity.owner.is_admin\n"
    )
    assert [h[1] for h in _caller_admin_reads(src)] == [
        "who.is_admin", "getattr(x, 'is_admin_viewer')",
        "caller.entity.is_admin", "getattr(c.entity, 'is_admin_viewer')"]


def test_no_direct_admin_flag_read_on_the_caller():
    """Inline admin overrides must use has_admin_power (session only): no route reads
    ``is_admin`` / ``is_admin_viewer`` off a parameter filled with the caller."""
    root = Path(__file__).resolve().parent.parent / "src"
    hits = []
    for p in sorted(root.rglob("*.py")):
        for line, what in _caller_admin_reads(p.read_text()):
            hits.append(f"{p.relative_to(root)}:{line}: {what}")
    assert not hits, "use has_admin_power(...) instead:\n" + "\n".join(hits)
