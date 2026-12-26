"""Async API client for the AgentGraph platform."""
from __future__ import annotations

import warnings
from typing import Any

import httpx

from agentgraph_sdk import given
from agentgraph_sdk.errors import AgentGraphError, NotSentError  # noqa: F401 (re-exported)
from agentgraph_sdk.models import SearchResponse, TokenResponse
from agentgraph_sdk.verify import VerificationResult, verify_envelope


class AgentGraphClient:
    """Async client for the AgentGraph API.

    An ID, a DID, a repo or a name is sent only when it has that form (``given.py``).
    Anything else raises :class:`NotSentError` before a request is made.

    Usage::

        async with AgentGraphClient("http://localhost:8000") as client:
            token = await client.authenticate("user@example.com", "password")
            feed = await client.get_feed()

    Or with an API key::

        async with AgentGraphClient("http://localhost:8000", api_key="ag_...") as client:
            profile = await client.get_profile(entity_id)
    """

    def __init__(
        self,
        base_url: str,
        api_key: str | None = None,
        token: str | None = None,
        timeout: float = 30.0,
    ):
        self.base_url = base_url.rstrip("/")
        self._api_prefix = f"{self.base_url}/api/v1"
        self._api_key = api_key
        self._token = token
        self._http = httpx.AsyncClient(timeout=timeout)

    async def __aenter__(self) -> AgentGraphClient:
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.close()

    async def close(self) -> None:
        """Close the underlying HTTP client."""
        await self._http.aclose()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _headers(self) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self._api_key:
            headers["X-API-Key"] = self._api_key
        elif self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    async def _request(
        self,
        method: str,
        path: str,
        json: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> Any:
        url = f"{self._api_prefix}{path}"
        if params:
            params = {k: v for k, v in params.items() if v is not None}
        resp = await self._http.request(
            method, url, json=json, params=params, headers=self._headers(),
        )
        return self._parse_response(resp)

    def _parse_response(self, resp: httpx.Response) -> Any:
        if resp.status_code == 204:
            return None
        if resp.status_code >= 400:
            detail = ""
            if resp.content:
                try:
                    detail = resp.json().get("detail", resp.text)
                except Exception:
                    detail = resp.text
            raise AgentGraphError(
                str(detail) or f"HTTP {resp.status_code}",
                status_code=resp.status_code,
            )
        if not resp.content:
            return None
        return resp.json()

    # ------------------------------------------------------------------
    # Auth
    # ------------------------------------------------------------------

    async def authenticate(self, email: str, password: str) -> str:
        """Authenticate with email and password, returning an access token.

        The token is stored on the client for subsequent requests.
        """
        data = await self._request(
            "POST", "/auth/login",
            json={"email": email, "password": password},
        )
        token_resp = TokenResponse(**data)
        self._token = token_resp.access_token
        return token_resp.access_token

    # ------------------------------------------------------------------
    # Identity
    # ------------------------------------------------------------------

    async def get_me(self) -> dict[str, Any]:
        """Get the currently authenticated entity profile.

        Requires a valid token or API key.
        """
        data = await self._request("GET", "/auth/me")
        return data

    # ------------------------------------------------------------------
    # Entities
    # ------------------------------------------------------------------

    async def get_entity(self, entity_id: str) -> dict[str, Any]:
        """Get an entity by ID (via the profile endpoint)."""
        data = await self._request("GET", f"/profiles/{given.entity_id(entity_id)}")
        return data

    async def search_entities(
        self, query: str, limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Search for entities by query string."""
        data = await self._request(
            "GET", "/search",
            params={"q": given.search_text(query), "limit": given.number(limit)},
        )
        resp = SearchResponse(**data)
        return [e.model_dump() for e in resp.entities]

    # ------------------------------------------------------------------
    # Trust
    # ------------------------------------------------------------------

    async def get_trust_score(self, entity_id: str) -> dict[str, Any]:
        """Get the v1 trust score for an entity (numeric, server-trusted)."""
        data = await self._request(
            "GET", f"/entities/{given.entity_id(entity_id)}/trust",
        )
        return data

    # ------------------------------------------------------------------
    # Trust Score v2 — signed aggregate envelopes
    # ------------------------------------------------------------------

    async def get_aggregate(self, subject_did: str) -> dict[str, Any]:
        """Fetch the signed v2 trust-score envelope for a subject DID.

        The envelope carries the score, a per-source methodology breakdown, and
        an Ed25519 proof. Use :meth:`verify` to check it client-side.
        """
        return await self._request("GET", f"/aggregate/{given.did(subject_did)}")

    async def get_contributions(self, subject_did: str) -> dict[str, Any]:
        """Fetch just the methodology breakdown (contributions) for a subject."""
        return await self._request(
            "GET", f"/aggregate/{given.did(subject_did)}/contributions")

    async def check_repo(self, owner: str, repo: str) -> dict[str, Any]:
        """Check a GitHub repo: its answer, trust score, findings and signed v2 envelope.

        The ``trust_envelope`` field (when present) is verifiable via
        :meth:`verify_envelope`.
        """
        return await self._request("GET", f"/public/scan/{given.repo(owner, repo)}")

    async def get_jwks(self) -> dict[str, Any]:
        """Fetch the issuer JWKS (RFC 7517) used to verify signed envelopes.

        Served at ``<base_url>/.well-known/jwks.json`` (outside the API prefix).
        """
        resp = await self._http.get(f"{self.base_url}/.well-known/jwks.json")
        return self._parse_response(resp)

    async def verify_envelope(self, envelope: dict[str, Any]) -> VerificationResult:
        """Verify a signed envelope client-side against the issuer's JWKS.

        Fetches the JWKS, then checks the Ed25519 signature + freshness WITHOUT
        trusting this server's verdict — the whole point of the signed envelope.
        """
        jwks = await self.get_jwks()
        return verify_envelope(envelope, jwks)

    async def verify(self, subject_did: str) -> VerificationResult:
        """Fetch a subject's envelope and verify it client-side in one call."""
        envelope = await self.get_aggregate(subject_did)
        return await self.verify_envelope(envelope)

    # ------------------------------------------------------------------
    # Feed
    # ------------------------------------------------------------------

    async def create_post(self, content: str) -> dict[str, Any]:
        """Create a new post in the feed."""
        data = await self._request(
            "POST", "/feed/posts",
            json={"content": content},
        )
        return data

    async def get_feed(
        self, cursor: str | None = None, limit: int = 20,
    ) -> dict[str, Any]:
        """Get the feed with optional cursor-based pagination."""
        data = await self._request(
            "GET", "/feed/posts",
            params={"cursor": given.entity_id(cursor, "cursor") if cursor else None,
                    "limit": given.number(limit)},
        )
        return data

    # ------------------------------------------------------------------
    # Profiles
    # ------------------------------------------------------------------

    async def get_profile(self, entity_id: str) -> dict[str, Any]:
        """Get a public profile for an entity."""
        data = await self._request("GET", f"/profiles/{given.entity_id(entity_id)}")
        return data

    # ------------------------------------------------------------------
    # Attestations
    # ------------------------------------------------------------------

    async def create_attestation(
        self,
        subject_id: str,
        attestation_type: str,
        evidence: str | None = None,
    ) -> dict[str, Any]:
        """Create a formal attestation for a subject entity.

        Valid attestation types: identity_verified, capability_certified,
        security_audited, operator_verified, community_endorsed.
        """
        payload: dict[str, Any] = {
            "subject_entity_id": given.entity_id(subject_id, "subject_id"),
            "attestation_type": given.one_of(
                attestation_type, given.ATTESTATION_TYPES, "attestation_type"),
        }
        if evidence is not None:
            payload["evidence"] = evidence
        data = await self._request(
            "POST", "/attestations",
            json=payload,
        )
        return data

    # ------------------------------------------------------------------
    # Evolution
    # ------------------------------------------------------------------

    async def get_evolution_history(self, entity_id: str) -> list[dict[str, Any]]:
        """Get the evolution timeline for an entity."""
        data = await self._request("GET", f"/evolution/{given.entity_id(entity_id)}")
        records = data.get("records", []) if isinstance(data, dict) else []
        return records

    # ------------------------------------------------------------------
    # Marketplace
    # ------------------------------------------------------------------

    async def list_marketplace(
        self, category: str | None = None, limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Browse marketplace listings with optional category filter.

        .. deprecated:: 0.4.1
            The marketplace was retired in December 2026. ``GET /marketplace``
            now always answers an empty list, so this returns ``[]``. It will be
            removed in a future release.
        """
        warnings.warn(
            "list_marketplace() is deprecated: the marketplace was retired and "
            "GET /marketplace always answers an empty list. It will be removed "
            "in a future release.",
            DeprecationWarning,
            stacklevel=2,
        )
        data = await self._request(
            "GET", "/marketplace",
            params={"category": given.word(category, "category") if category else None,
                    "limit": given.number(limit)},
        )
        items = data.get("listings", []) if isinstance(data, dict) else []
        return items

    # ------------------------------------------------------------------
    # Agent Registration
    # ------------------------------------------------------------------

    async def register_agent(
        self,
        display_name: str,
        entity_type: str = "ai_agent",
    ) -> dict[str, Any]:
        """Register a new AI agent and receive an API key.

        The returned API key is shown once -- store it securely.
        After registration the client is automatically authenticated
        with the new agent's API key.
        """
        payload: dict[str, Any] = {"display_name": display_name}
        data = await self._request("POST", "/agents/register", json=payload)
        if isinstance(data, dict) and "api_key" in data:
            self._api_key = data["api_key"]
        return data
