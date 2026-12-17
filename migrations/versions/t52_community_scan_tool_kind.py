"""community_scans.tool_kind: what kind of agent tool a row is.

The tool sitemap ranks MCP servers, skills and agent frameworks first
(src/tool_sitemap_selection.py, selection version 2). Whether a GitHub repo is an MCP
server was known only inside page_snapshot, which the ranking must not read, so the
kind gets a small indexed column. Every capture sets it
(``tool_sitemap_selection.tool_kind_of_scan``); this backfills the rows already stored
by the same rule over their snapshot and name
(``tool_sitemap_selection.tool_kind_of_snapshot``; tests/test_tool_sitemap_selection.py
checks the two agree). Rows with no kind stay NULL.

Revision ID: t52
Revises: t51
Create Date: 2026-12-14
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "t52"
down_revision = "t51"
branch_labels = None
depends_on = None

# Copies of tool_sitemap_selection's rule, frozen here as a migration should be.
MCP_NAME_WORDS = ("mcp", "model-context-protocol", "modelcontextprotocol")
MCP_NAME_SURFACES = ("npm", "pypi", "docker")
FRAMEWORK_WORDS = (
    "langchain", "langgraph", "llama-index", "llamaindex", "crewai", "semantic-kernel",
    "dspy", "pydantic-ai", "openai-agents", "smolagents", "mastra",
)
FRAMEWORK_EXACT = (
    "autogen", "pyautogen", "autogen-agentchat", "autogen-core", "autogen-ext",
    "haystack", "haystack-ai", "farm-haystack",
)
FRAMEWORK_SURFACES = ("github", "npm", "pypi")


def _any_word(words: tuple[str, ...]) -> str:
    return "(" + " OR ".join(f"strpos(n, '{w}') > 0" for w in words) + ")"


def _in(values: tuple[str, ...]) -> str:
    return "(" + ", ".join(f"'{v}'" for v in values) + ")"


def _framework() -> str:
    """Whole name tokens (``t``: the name with each run of - / . _ @ read as one "-")."""
    tokens = " OR ".join(f"strpos('-' || t || '-', '-{w}-') > 0" for w in FRAMEWORK_WORDS)
    return f"(btrim(t, '-') IN {_in(FRAMEWORK_EXACT)} OR {tokens})"


def kind_case_sql() -> str:
    """CASE over ``surface``, ``n`` (the lowercased name, "_" read as "-"), ``t`` (its
    tokens) and ``page_snapshot``: the kind, or NULL."""
    return (
        "CASE"
        " WHEN surface = 'mcp' OR page_snapshot->>'is_mcp_server' = 'true'"
        f" OR (surface IN {_in(MCP_NAME_SURFACES)} AND {_any_word(MCP_NAME_WORDS)})"
        " THEN 'mcp'"
        " WHEN surface = 'openclaw' OR (surface = 'github'"
        " AND jsonb_typeof(page_snapshot->'skill_repo') = 'object') THEN 'skill'"
        f" WHEN surface IN {_in(FRAMEWORK_SURFACES)} AND {_framework()}"
        " THEN 'framework'"
        " END"
    )


def backfill_sql() -> str:
    return (
        "UPDATE community_scans c SET tool_kind = s.k FROM ("
        f"SELECT id, {kind_case_sql()} AS k FROM ("
        "SELECT id, surface, page_snapshot, replace(lower(repo), '_', '-') AS n,"
        " regexp_replace(lower(repo), '[-/._@]+', '-', 'g') AS t"
        " FROM community_scans) r"
        ") s WHERE s.id = c.id AND s.k IS NOT NULL"
    )


def upgrade() -> None:
    # Fail fast rather than queue behind a long read on community_scans (and block
    # every query queued behind this DDL): a timeout fails the migration loudly, and
    # rerunning it is safe (the whole migration is one transaction).
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.add_column("community_scans", sa.Column("tool_kind", sa.String(16), nullable=True))
    op.execute(sa.text(backfill_sql()))
    op.create_index("ix_community_scans_surface_tool_kind", "community_scans",
                    ["surface", "tool_kind"])


def downgrade() -> None:
    op.drop_index("ix_community_scans_surface_tool_kind", table_name="community_scans")
    op.drop_column("community_scans", "tool_kind")
