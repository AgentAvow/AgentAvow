"""Public scans never read a private repo, even when the server's own GitHub token can."""
from __future__ import annotations

import pytest

from src.scanner import scan as scan_mod


def _fake_tree(private: bool):
    async def fake(owner, repo, token, meta_out=None):
        if meta_out is not None:
            meta_out["private"] = private
            meta_out["description"] = "d"
            meta_out["stars"] = 1
        return [{"path": "README.md", "type": "blob"}], False, True, "main"
    return fake


@pytest.mark.asyncio
async def test_public_scan_refuses_private_repo(monkeypatch):
    monkeypatch.setattr(scan_mod, "_fetch_repo_tree", _fake_tree(True))
    r = await scan_mod.scan_repo("acme/secret", token="server-token")
    assert r.error and "private" in r.error.lower()
    assert not r.findings


@pytest.mark.asyncio
async def test_user_token_scan_may_read_private_repo(monkeypatch):
    monkeypatch.setattr(scan_mod, "_fetch_repo_tree", _fake_tree(True))
    r = await scan_mod.scan_repo("acme/secret", token="user-token", allow_private=True)
    assert not (r.error and "private" in r.error.lower())


@pytest.mark.asyncio
async def test_public_repo_unchanged(monkeypatch):
    monkeypatch.setattr(scan_mod, "_fetch_repo_tree", _fake_tree(False))
    r = await scan_mod.scan_repo("acme/open", token="server-token")
    assert not (r.error and "private" in r.error.lower())


@pytest.mark.asyncio
async def test_skill_scan_refuses_private_repo(monkeypatch):
    async def tok():
        return "server-token"
    monkeypatch.setattr("src.github_auth.get_github_token", tok)
    monkeypatch.setattr(scan_mod, "_fetch_repo_tree", _fake_tree(True))
    r = await scan_mod.scan_skill("acme", "secret")
    assert r.error == "Repository not found or unreadable"


def test_tree_fetch_records_private_flag():
    src = open(scan_mod.__file__).read()
    assert 'meta_out["private"] = bool(_repo_json.get("private"))' in src
