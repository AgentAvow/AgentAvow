"""The pages sitemap as tests see it.

The page list lives in web/sitemap-pages.json; web/scripts/sitemap.mjs writes it out as
/sitemap-pages.xml at build time with lastmod dates from git. Tests that ask "is this
page in the sitemap" read the list through here, as the same <loc> lines.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONFIG = json.loads((ROOT / "web" / "sitemap-pages.json").read_text())


def pages_sitemap_text() -> str:
    """The pages sitemap's <url><loc> lines, without lastmod."""
    return "\n".join(
        f"<url><loc>{CONFIG['site']}{page['path']}</loc></url>" for page in CONFIG["pages"]
    )
