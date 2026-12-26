"""x402 verify-then-pay guard. Retired for now, because our server has no answer to give.

Without your own ``fetch_attestation`` it asks nobody and lets no payment through, with
every setting. With one, it refuses to pay an endpoint whose signed attestation has a
critical or high finding.

Design notes
------------
* **Offline verify.** The attestation is signature-verified client-side via
  ``agentgraph_sdk.verify``, so the endpoint can't forge a clean verdict.
* **Composes as a PRE_PAYMENT_GUARD screen.** The deny rule here is identical to the
  reference safety screen + conformance vectors in
  ``docs/conformance/x402-safety-screen-v0/`` (deny on critical/high; admit-with-reason
  when un-attested).
* **fail policy is the host's choice.** When your ``fetch_attestation`` gives back None,
  ``require_safety=False`` (default) admits the endpoint with a reason (never silent);
  ``require_safety=True`` refuses it.
"""
from __future__ import annotations

from typing import Any, Awaitable, Callable

from agentgraph_sdk.given import shown_address

_BLOCKING = ("critical", "high")
_RETIRED = ("the payment guard is retired for now, because our server has no answer to give. "
            "Nothing was sent or paid. It works only with your own fetch_attestation")


class PaymentRefused(Exception):
    """Raised when the safety verdict says do not pay this endpoint."""

    def __init__(self, endpoint: str, verdict: dict[str, Any]):
        self.endpoint = endpoint
        self.verdict = verdict
        # The exact address stays in ``endpoint``; the text, which ends up in logs, has
        # neither a login nor the query.
        why = verdict.get("detail") or verdict.get("reason", "denied")
        super().__init__(f"refused to pay {shown_address(endpoint)}: {why}")


def _findings(att: dict) -> dict:
    return ((att or {}).get("attestation", {}) or {}).get("payload", {}).get("findings", {}) or {}


def evaluate(attestation: dict | None) -> dict[str, Any]:
    """Pure deny rule — mirrors docs/conformance/x402-safety-screen-v0/safety_screen.py."""
    if not attestation:
        return {"verdict": "admit", "reason": "no_safety_attestation"}
    f = _findings(attestation)
    blocking = {s: int(f.get(s, 0) or 0) for s in _BLOCKING}
    if sum(blocking.values()) > 0:
        entities = sorted(s for s, n in blocking.items() if n > 0)
        parts = ", ".join(f"{blocking[s]} {s}" for s in entities)
        grade = (attestation.get("attestation", {}) or {}).get("payload", {}).get("grade")
        reason = f"endpoint graded {grade}: {parts} finding(s)" if grade else f"{parts} finding(s)"
        return {"verdict": "deny", "reason": reason, "entities": entities}
    return {"verdict": "admit"}


class X402SafetyGuard:
    """Verify-then-pay guard for an x402 client. Retired for now, because our server has no
    answer to give: without your own ``fetch_attestation`` it lets no payment through.

    Example::

        guard = X402SafetyGuard(client, fetch_attestation=my_attestation)
        result = await guard.guarded_pay(endpoint_url, pay_fn=do_x402_payment)

    ``my_attestation`` is your own coroutine: it takes the address and gives back a signed
    attestation or None.

    ``do_x402_payment`` is your existing payment coroutine; it only runs if the
    endpoint is admitted. On a deny, :class:`PaymentRefused` is raised and no payment
    is attempted.
    """

    def __init__(
        self,
        client: Any = None,
        *,
        require_safety: bool = False,
        fetch_attestation: Callable[[str], Awaitable[dict | None]] | None = None,
        verify_signature: bool = True,
    ) -> None:
        self._client = client
        self._require_safety = require_safety
        self._verify_signature = verify_signature
        self._fetch = fetch_attestation

    async def check(self, endpoint_url: str) -> dict[str, Any]:
        """Return the safety verdict for ``endpoint_url``; raise PaymentRefused on deny.

        Verifies the attestation signature client-side before trusting the verdict.
        """
        if self._fetch is None:  # whatever ``require_safety`` says; nobody is asked
            raise PaymentRefused(endpoint_url, {
                "verdict": "deny", "reason": "guard_retired", "detail": _RETIRED})
        attestation = await self._fetch(endpoint_url)

        if attestation and self._verify_signature and self._client is not None:
            res = await self._client.verify_envelope(attestation)
            if not res:
                refused = {"verdict": "deny", "reason": "attestation_signature_invalid"}
                raise PaymentRefused(endpoint_url, refused)

        verdict = evaluate(attestation)

        if verdict["verdict"] == "deny":
            raise PaymentRefused(endpoint_url, verdict)
        if verdict.get("reason") == "no_safety_attestation" and self._require_safety:
            refused = {"verdict": "deny", "reason": "no_safety_attestation_and_required"}
            raise PaymentRefused(endpoint_url, refused)
        return verdict

    async def guarded_pay(
        self, endpoint_url: str, pay_fn: Callable[[], Awaitable[Any]]
    ) -> Any:
        """Check safety, then run ``pay_fn`` only if admitted."""
        await self.check(endpoint_url)
        return await pay_fn()


__all__ = ["X402SafetyGuard", "PaymentRefused", "evaluate"]
