"""DNS resolution + SSRF guard applied before any outbound probe.

:func:`app.core.validators.normalize_and_validate_domain` rejects what can be
judged syntactically (IP literals, ``localhost``, reserved suffixes). This module
adds the *resolution* half: the normalized hostname is resolved and every answer
must be globally routable. Loopback (``127.0.0.0/8``), RFC1918, link-local
(``169.254.0.0/16``), CGNAT/Tailscale (``100.64.0.0/10``) and the IPv6
equivalents are blocked **before** a connection is attempted, which is what makes
"passive only" enforceable.

Failure codes are safe to return to the edge: ``SSRF_BLOCKED`` (never contact
this target) and ``DNS_RESOLUTION_FAILED`` (upstream degradation, not abuse).
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from typing import Awaitable, Callable, Iterable

from app.core.validators import (
    ERROR_SSRF_BLOCKED,
    DomainValidationError,
    normalize_and_validate_domain,
)

ERROR_DNS_RESOLUTION_FAILED = "DNS_RESOLUTION_FAILED"

#: Address space that must never be contacted, whatever DNS answers.
BANNED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),  # loopback
    ipaddress.ip_network("10.0.0.0/8"),  # RFC1918
    ipaddress.ip_network("172.16.0.0/12"),  # RFC1918
    ipaddress.ip_network("192.168.0.0/16"),  # RFC1918
    ipaddress.ip_network("169.254.0.0/16"),  # link-local / cloud metadata
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT / Tailscale
    ipaddress.ip_network("0.0.0.0/8"),  # "this network"
    ipaddress.ip_network("::1/128"),  # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),  # IPv6 unique-local
    ipaddress.ip_network("fe80::/10"),  # IPv6 link-local
)

Resolver = Callable[[str], Awaitable[Iterable[str]]]


def is_blocked_ip(address: str) -> bool:
    """True when ``address`` must never be contacted (fail closed on bad input)."""
    try:
        ip = ipaddress.ip_address(address.strip().strip("[]"))
    except ValueError:
        return True

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    for network in BANNED_NETWORKS:
        if network.version == ip.version and ip in network:  # type: ignore[operator]
            return True

    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


async def resolve_host(host: str) -> list[str]:
    """Default resolver: system ``getaddrinfo`` off the event loop."""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


async def validate_target(raw_domain: str, resolve: Resolver | None = None) -> str:
    """Normalize and SSRF-check a scan target; returns the canonical hostname."""
    host = normalize_and_validate_domain(raw_domain)
    resolver = resolve or resolve_host

    try:
        addresses = list(await resolver(host))
    except DomainValidationError:
        raise
    except Exception as exc:  # DNS failure is degradation, never SSRF
        raise DomainValidationError(
            ERROR_DNS_RESOLUTION_FAILED, f"DNS lookup failed ({type(exc).__name__})"
        ) from exc

    if not addresses:
        raise DomainValidationError(ERROR_DNS_RESOLUTION_FAILED, "no address records")

    for address in addresses:
        if is_blocked_ip(address):
            raise DomainValidationError(
                ERROR_SSRF_BLOCKED, "target resolves to a non-public address"
            )

    return host


__all__ = [
    "BANNED_NETWORKS",
    "ERROR_DNS_RESOLUTION_FAILED",
    "Resolver",
    "is_blocked_ip",
    "resolve_host",
    "validate_target",
]
