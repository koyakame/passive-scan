"""Shared httpx defaults for the outbound passive probes (HTTP, RDAP, CT logs).

Keeping the user agent, the per-call timeout and the redirect policy in one
place means every probe is bounded the same way: a slow target can never hold a
scan open, and no probe silently follows an unbounded redirect chain. Probes
that need the registry's canonical answer (RDAP) pass ``follow_redirects=True``
so ``rdap.org`` can bounce them to the authoritative registry server.
"""

from __future__ import annotations

from typing import Final, Mapping

import httpx

#: One outbound call may never exceed this (see architecture §12).
HTTP_TIMEOUT_SECONDS: Final[float] = 5.0

#: Hard bound on redirect hops, whether the caller enables redirects or not.
MAX_REDIRECTS: Final[int] = 3

#: Identifies the passive scanner; no cookies, no credentials.
USER_AGENT: Final[str] = "PassiveScan/0.1 (+passive-checks; no intrusive probes)"

#: Default headers of every probe: JSON-ish requests, no browser fingerprint.
BASE_HEADERS: Final[Mapping[str, str]] = {
    "user-agent": USER_AGENT,
    "accept": "application/json",
}


def build_async_client(
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    follow_redirects: bool = True,
    max_redirects: int = MAX_REDIRECTS,
    timeout: float = HTTP_TIMEOUT_SECONDS,
    headers: Mapping[str, str] | None = None,
) -> httpx.AsyncClient:
    """One bounded :class:`httpx.AsyncClient`; ``transport`` is for tests."""
    return httpx.AsyncClient(
        follow_redirects=follow_redirects,
        max_redirects=max_redirects,
        timeout=timeout,
        headers={**BASE_HEADERS, **(headers or {})},
        verify=True,
        trust_env=False,
        transport=transport,
    )


__all__ = [
    "BASE_HEADERS",
    "HTTP_TIMEOUT_SECONDS",
    "MAX_REDIRECTS",
    "USER_AGENT",
    "build_async_client",
]
