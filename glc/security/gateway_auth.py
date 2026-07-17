"""Front-door authentication and rate limiting for the public data plane.

Findings A1, A2, C5. Move 1 put the gateway on a public URL with no front
door: `/v1/chat`, `/v1/embed`, `/v1/vision`, and the info endpoints
(`/v1/status`, `/v1/providers`, ...) ran for anyone with the URL. This
module adds a bearer-token gate and a per-client rate limiter.

Posture: **enforced when configured.** A deployment secures itself by
setting the two env vars below; local development and the test suite run
with them unset (open mode) so nothing here changes their behaviour. The
Modal deployment MUST set GLC_GATEWAY_API_KEY (and should set
GLC_DATAPLANE_RPM) — see modal_app.py and FINDINGS.md.

  GLC_GATEWAY_API_KEY   bearer token required on protected routes when set
  GLC_DATAPLANE_RPM     max requests per client per 60s when > 0

Maps to invariant 2 (every action checked against the caller) and
invariant 8 (hard limits on usage).
"""

from __future__ import annotations

import hmac
import os
import time
from collections import defaultdict, deque

from fastapi import Header, HTTPException, Request


def auth_enabled() -> bool:
    return bool(os.getenv("GLC_GATEWAY_API_KEY"))


def _rpm_limit() -> int:
    try:
        return int(os.getenv("GLC_DATAPLANE_RPM", "0"))
    except ValueError:
        return 0


# Per-client fixed-window request timestamps. Keyed by client host.
_WINDOW_SECONDS = 60
_hits: dict[str, deque[float]] = defaultdict(deque)


def _check_rate(client_host: str) -> None:
    limit = _rpm_limit()
    if limit <= 0:
        return
    now = time.time()
    dq = _hits[client_host]
    cutoff = now - _WINDOW_SECONDS
    while dq and dq[0] < cutoff:
        dq.popleft()
    if len(dq) >= limit:
        raise HTTPException(429, "rate limit exceeded")
    dq.append(now)


def require_gateway_auth(request: Request, authorization: str | None = Header(default=None)) -> None:
    """FastAPI dependency for data-plane and info routes.

    When GLC_GATEWAY_API_KEY is set, a matching bearer token is required
    (constant-time compare). When GLC_DATAPLANE_RPM > 0, a per-client rate
    limit is enforced. Both are no-ops when unset."""
    client_host = request.client.host if request.client else "unknown"
    _check_rate(client_host)

    key = os.getenv("GLC_GATEWAY_API_KEY")
    if not key:
        return  # open mode — deployment has not configured a front door
    presented = ""
    if authorization and authorization.startswith("Bearer "):
        presented = authorization.removeprefix("Bearer ").strip()
    if not presented or not hmac.compare_digest(presented, key):
        raise HTTPException(401, "missing or invalid gateway API key")
