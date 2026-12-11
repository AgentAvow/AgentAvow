"""Import this tree's agentgraph_trust, never an installed copy."""
from __future__ import annotations

import pathlib
import sys

import pytest

PKG_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG_ROOT))

from agentgraph_trust import server as srv  # noqa: E402

assert pathlib.Path(srv.__file__).resolve().parent.parent == PKG_ROOT, srv.__file__


@pytest.fixture(autouse=True)
def _private_state(tmp_path, monkeypatch):
    """The watch line's day file goes to a temp folder, never the real cache dir; no
    client is remembered between tests; the opt-out is unset."""
    monkeypatch.setattr(srv, "_state_dir", lambda: tmp_path / "agentavow-mcp")
    monkeypatch.setitem(srv._CLIENT, "source", None)
    monkeypatch.delenv("AGENTAVOW_NO_WATCH_LINE", raising=False)
