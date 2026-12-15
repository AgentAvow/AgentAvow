"""Centralized SSRF validation for all URL-accepting endpoints.

Uses Python's ipaddress module for proper IP range checking instead
of fragile startswith() string matching.  Includes DNS rebinding
protection: hostnames are resolved and their IPs checked against
blocked ranges before any HTTP request is made.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import socket
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

# Hostnames that always resolve to loopback/internal
_BLOCKED_HOSTNAMES = frozenset({
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
})


def _is_blocked_ip(hostname: str) -> bool:
    """Check if a hostname is an IP address pointing to a blocked range."""
    # Strip IPv6 brackets
    clean = hostname.strip("[]")
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False

    return (
        addr.is_private        # RFC1918 (10/8, 172.16/12, 192.168/16) + IPv6 fc00::/7
        or addr.is_loopback    # 127.0.0.0/8, ::1
        or addr.is_link_local  # 169.254.0.0/16, fe80::/10
        or addr.is_multicast   # 224.0.0.0/4, ff00::/8
        or addr.is_reserved    # other IANA reserved
        or addr.is_unspecified  # 0.0.0.0, ::
        or _in_cgnat(addr)     # 100.64.0.0/10 (carrier-grade NAT)
    )


def _in_cgnat(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Check if address falls in CGNAT range (100.64.0.0/10)."""
    if isinstance(addr, ipaddress.IPv4Address):
        return addr in ipaddress.IPv4Network("100.64.0.0/10")
    return False


def validate_url(url: str, *, field_name: str = "url") -> str:
    """Validate a URL is not pointing to internal/private addresses.

    Args:
        url: The URL to validate.
        field_name: Name of the field for error messages.

    Returns:
        The validated URL string.

    Raises:
        ValueError: If the URL points to an internal address or has
            an invalid scheme.
    """
    if not url.startswith(("https://", "http://")):
        raise ValueError(f"{field_name} must use http:// or https:// scheme")

    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()

    if not hostname:
        raise ValueError(f"{field_name} must contain a valid hostname")

    # Check blocked hostnames
    if hostname in _BLOCKED_HOSTNAMES:
        raise ValueError(f"{field_name} cannot point to internal addresses")

    # Check if hostname is an IP in a blocked range
    if _is_blocked_ip(hostname):
        raise ValueError(f"{field_name} cannot point to internal addresses")

    # DNS rebinding protection: resolve the hostname and verify the resolved
    # IPs are not in blocked ranges.  This prevents an attacker from pointing
    # a DNS name at 127.0.0.1 or an internal service.
    if not _is_blocked_ip(hostname):  # skip if already checked as IP literal
        _check_resolved_ips(hostname, field_name)

    return url


def _check_resolved_ips(hostname: str, field_name: str) -> None:
    """Resolve a hostname via DNS and reject if any address is blocked."""
    try:
        results = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror:
        # DNS resolution failed — let the downstream HTTP client handle it
        logger.debug("DNS resolution failed for %s, skipping rebind check", hostname)
        return

    for family, _type, _proto, _canonname, sockaddr in results:
        ip_str = sockaddr[0]
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
            or _in_cgnat(addr)
        ):
            raise ValueError(
                f"{field_name} resolves to a blocked internal address"
            )


def validate_url_https(url: str, *, field_name: str = "url") -> str:
    """Like validate_url but requires https:// scheme."""
    if not url.startswith("https://"):
        raise ValueError(f"{field_name} must use https:// scheme")

    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()

    if not hostname:
        raise ValueError(f"{field_name} must contain a valid hostname")

    if hostname in _BLOCKED_HOSTNAMES:
        raise ValueError(f"{field_name} cannot point to internal addresses")

    if _is_blocked_ip(hostname):
        raise ValueError(f"{field_name} cannot point to internal addresses")

    # DNS rebinding protection
    if not _is_blocked_ip(hostname):
        _check_resolved_ips(hostname, field_name)

    return url


def _ip_is_blocked(ip_str: str) -> bool:
    """True if a resolved IP string is in a blocked range (or unparseable)."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # can't parse → refuse
    return (
        addr.is_private or addr.is_loopback or addr.is_link_local
        or addr.is_multicast or addr.is_reserved or addr.is_unspecified
        or _in_cgnat(addr)
    )


def resolve_and_validate(hostname: str, *, field_name: str = "url") -> list[str]:
    """Resolve a hostname and return its SAFE public IPs (raising if ANY is blocked).
    Returns ``[]`` if resolution fails, so the caller can let the HTTP client surface
    the DNS error naturally. Powers the pinned transport below."""
    try:
        results = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror:
        return []
    ips: list[str] = []
    for _family, _type, _proto, _canon, sockaddr in results:
        ip_str = sockaddr[0]
        if _ip_is_blocked(ip_str):
            raise ValueError(f"{field_name} resolves to a blocked internal address")
        if ip_str not in ips:
            ips.append(ip_str)
    return ips


# DNS lookups for user-supplied hosts run in this dedicated, bounded pool, never in
# the event loop's default executor: a hostile name whose DNS never answers holds a
# thread for the whole resolver timeout, and enough of them would otherwise queue
# every other lookup in the worker (new DB and Redis connections, outbound fetches).
DNS_WORKERS = 4
_dns_pool = None


def _dns_executor():
    global _dns_pool
    if _dns_pool is None:
        from concurrent.futures import ThreadPoolExecutor

        _dns_pool = ThreadPoolExecutor(max_workers=DNS_WORKERS,
                                       thread_name_prefix="ssrf-dns")
    return _dns_pool


async def run_dns(fn, *args, **kwargs):
    """Run a blocking DNS-resolving call (``resolve_and_validate``, ``validate_url``
    and friends) in the guard's own pool and await it."""
    import asyncio
    import functools

    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(_dns_executor(),
                                      functools.partial(fn, *args, **kwargs))


def build_ssrf_safe_transport(**transport_kwargs):
    """An httpx AsyncHTTPTransport that closes the DNS-rebind TOCTOU: it resolves +
    validates the host ONCE and connects to that exact validated IP, preserving the
    Host header and TLS SNI (cert still verified against the original hostname). Without
    this, the guard's pre-flight IP check and httpx's own connect-time resolution are
    two separate lookups — an attacker's DNS can pass the check then rebind to
    127.0.0.1/169.254.169.254 for the real connection."""
    import httpx

    class _SsrfSafeTransport(httpx.AsyncHTTPTransport):
        async def handle_async_request(self, request):
            host = request.url.host or ""
            # IP-literal host: validate directly, no resolution/rebind possible.
            try:
                ipaddress.ip_address(host.strip("[]"))
                if _ip_is_blocked(host.strip("[]")):
                    raise ValueError(f"blocked internal address: {host}")
                return await super().handle_async_request(request)
            except ValueError as exc:
                if "blocked" in str(exc):
                    raise
                # not an IP literal → resolve, validate, and PIN to the safe IP.
            # In the guard's own small thread pool: getaddrinfo blocks, a slow resolver
            # must not stall the event loop, and stalled lookups must not fill the
            # loop's default pool (asyncpg, Redis and httpx resolve through it).
            ips = await run_dns(resolve_and_validate, host, field_name="url")
            if not ips:
                # Fail closed. Handing the request on would let httpx do its own,
                # unvalidated lookup: a DNS server that fails the guard's lookups and
                # then answers with an internal address would get an unpinned connection.
                raise httpx.ConnectError(f"could not resolve host: {host}", request=request)
            # Connect to a validated IP; keep the original Host header (set at Request
            # creation) and force TLS SNI + cert verification against the real hostname.
            # If connecting fails, try the next address in getaddrinfo's order (RFC 6724),
            # so an AAAA-first answer on a box without IPv6 routing still reaches the v4
            # address. Every address in ``ips`` was validated above, and nothing is
            # resolved again here, so the rebind protection holds. Only connect-phase
            # failures fall through: nothing was sent yet. A read error or any response
            # ends the loop. This is one pass over the addresses, not a retry.
            original_url = request.url
            request.extensions = {**request.extensions, "sni_hostname": host}
            for i, ip in enumerate(ips):
                request.url = original_url.copy_with(host=ip)
                try:
                    return await super().handle_async_request(request)
                except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                    if i == len(ips) - 1:
                        raise
                    logger.debug("connect to %s (%s) failed, trying next: %s", host, ip, exc)

    return _SsrfSafeTransport(**transport_kwargs)


def ssrf_safe_async_client(**client_kwargs):
    """``httpx.AsyncClient`` wired with the rebind-safe transport (see above). Use for
    any fetch to a USER-SUPPLIED URL (e.g. a live MCP endpoint)."""
    import httpx

    return httpx.AsyncClient(transport=build_ssrf_safe_transport(), **client_kwargs)


_REDIRECT_STATUSES = (301, 302, 303, 307, 308)


async def ssrf_safe_follow(
    client, method: str, url: str, *, max_redirects: int = 3, **kwargs,
):
    """Send a request to a user-influenced URL and follow redirects by hand,
    validating every hop. Returns ``(response, final_url)``.

    ``client`` must come from ``ssrf_safe_async_client`` with redirects off. The
    pinned transport rewrites a request's host to the validated IP, so httpx's own
    redirect handling would resolve a relative ``Location`` against that IP;
    following here keeps the original hostname and re-checks each new one.
    Raises ``ValueError`` for a blocked hop or too many redirects.
    """
    from urllib.parse import urljoin

    for _ in range(max_redirects + 1):
        validate_url(url, field_name="url")
        resp = await client.request(method, url, **kwargs)
        location = resp.headers.get("location")
        if resp.status_code not in _REDIRECT_STATUSES or not location:
            return resp, url
        url = urljoin(url, location)
    raise ValueError("url redirected too many times")


def validate_url_optional(
    url: str | None, *, field_name: str = "url",
) -> str | None:
    """Validate URL if present, pass through None."""
    if url is None:
        return None
    return validate_url(url, field_name=field_name)


def validate_url_https_optional(
    url: str | None, *, field_name: str = "url",
) -> str | None:
    """Validate HTTPS URL if present, pass through None."""
    if url is None:
        return None
    return validate_url_https(url, field_name=field_name)

_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


class CredentialedURLError(ValueError):
    """The URL carries what looks like a credential in a place we cannot strip."""


def mcp_endpoint_identity(url: str) -> str:
    """The identity of an MCP server endpoint: scheme, host[:port] and path.

    A URL's ``user:pass@``, query and fragment are not part of which server it is, and a
    token or tenant there must never be fetched, cached, signed into a subject or listed
    in the public catalog, so they are dropped. A path segment that looks like a key (a
    UUID, a 32+ character alphanumeric run, or a 16+ character run mixing letters with
    three or more digits) cannot be dropped without changing the server, so the URL is
    refused instead. Same rule as the Claude Code plugin and the federation-port adapter.
    """
    from urllib.parse import unquote, urlsplit, urlunsplit

    p = urlsplit(url)
    host = (p.hostname or "").lower()
    if p.port:
        host = f"{host}:{p.port}"
    path = p.path or ""
    for segment in unquote(path).split("/"):
        if _UUID_RE.search(segment):
            raise CredentialedURLError("endpoint path looks like a credential")
        for run in re.split(r"[-_.~]", segment):
            if len(run) >= 32 and run.isalnum():
                raise CredentialedURLError("endpoint path looks like a credential")
            if len(run) >= 16 and re.search(r"[A-Za-z]", run) and len(re.findall(r"\d", run)) >= 3:
                raise CredentialedURLError("endpoint path looks like a credential")
    return urlunsplit((p.scheme.lower(), host, path, "", ""))
