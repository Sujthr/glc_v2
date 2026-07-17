"""SSRF guard for server-side URL fetches.

The gateway fetches caller-supplied URLs in a few places (the vision image
resolver being the reachable one). Without a guard, a caller can steer that
fetch at loopback, RFC-1918, link-local, or cloud-metadata addresses — the
classic SSRF that turns "fetch an image" into "read the instance's
credentials". This module centralises the defence:

  * only http/https schemes are allowed,
  * every hostname is resolved and *every* resolved address is checked
    against a blocklist of private / loopback / link-local / reserved /
    multicast ranges (IPv4 and IPv6, including v4-mapped v6),
  * redirects are followed manually so each hop's Location is re-validated
    (a public host that 302s to 169.254.169.254 is caught).

Fixes Session 12 finding C1. Breaks no security invariant on the LLM list
directly; it protects the gateway→external trust boundary (§3).
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

import httpx

MAX_REDIRECTS = 5
FETCH_TIMEOUT = 30


class BlockedURLError(Exception):
    """Raised when a URL resolves to a non-public address or bad scheme."""


def _ip_is_blocked(ip: ipaddress._BaseAddress) -> bool:
    # v4-mapped v6 (::ffff:a.b.c.d) — unwrap and check the embedded v4.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def assert_public_url(url: str) -> None:
    """Raise BlockedURLError unless *every* address `url`'s host resolves to
    is a public, routable address over http/https."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise BlockedURLError(f"scheme {parts.scheme!r} not allowed (http/https only)")
    host = parts.hostname
    if not host:
        raise BlockedURLError("url has no host")
    try:
        infos = socket.getaddrinfo(host, parts.port or (443 if parts.scheme == "https" else 80))
    except socket.gaierror as e:
        raise BlockedURLError(f"cannot resolve host {host!r}: {e}") from None
    if not infos:
        raise BlockedURLError(f"host {host!r} resolved to no addresses")
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            raise BlockedURLError(f"unparseable address {addr!r} for host {host!r}") from None
        if _ip_is_blocked(ip):
            raise BlockedURLError(
                f"host {host!r} resolves to non-public address {addr} — refusing SSRF-prone fetch"
            )


async def safe_get(url: str, *, headers: dict | None = None, timeout: int = FETCH_TIMEOUT) -> httpx.Response:
    """GET `url` with SSRF protection and manual, re-validated redirects.

    Every hop (including the initial URL and each Location) is checked with
    assert_public_url before the request is made, so a public host that
    redirects to a private one is caught."""
    current = url
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, headers=headers or {}) as client:
        for _ in range(MAX_REDIRECTS + 1):
            assert_public_url(current)
            resp = await client.get(current)
            if resp.is_redirect and "location" in resp.headers:
                current = str(resp.next_request.url) if resp.next_request else resp.headers["location"]
                continue
            return resp
    raise BlockedURLError(f"too many redirects (>{MAX_REDIRECTS}) starting at {url!r}")
