"""Scan-target normalization and SSRF rejection (pure, no network I/O).

``normalize_and_validate_domain`` turns whatever the edge forwards — a URL, an
IDN, a hostname with a port or a trailing dot — into the canonical ASCII
hostname that ``shared/schemas/scan_result.schema.json`` accepts, and rejects
anything the workers must never resolve:

* IPv4 / IPv6 literals (``127.0.0.1``, ``[::1]``, ``100.64.0.1`` …)
* ``localhost`` and single-label names (no dot)
* reserved / internal suffixes: ``.local``, ``.internal``, ``.lan``, ``.home``,
  ``.arpa``, ``.localhost``

Errors are :class:`DomainValidationError` (a ``ValueError``) carrying a
machine-readable ``code`` that the API returns as ``error_code``.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

ERROR_INVALID_DOMAIN = "INVALID_DOMAIN"
ERROR_SSRF_BLOCKED = "SSRF_BLOCKED"

MAX_HOSTNAME_LENGTH = 253
MAX_LABEL_LENGTH = 63

#: RFC 1035 label: alphanumeric and hyphen, never starting/ending with a hyphen.
LABEL_PATTERN = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
#: The shared schema only allows an alphabetic TLD (2-63 chars).
TLD_PATTERN = re.compile(r"^[a-z]{2,63}$")

BLOCKED_HOSTNAMES = frozenset({"localhost"})
BLOCKED_SUFFIXES = (".local", ".internal", ".lan", ".home", ".arpa", ".localhost")


class DomainValidationError(ValueError):
    """Rejected scan target. ``code`` is safe to surface to the caller."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _invalid(message: str) -> DomainValidationError:
    return DomainValidationError(ERROR_INVALID_DOMAIN, message)


def _blocked(message: str) -> DomainValidationError:
    return DomainValidationError(ERROR_SSRF_BLOCKED, message)


def _hostname_from(raw: str) -> str:
    """Strip scheme, userinfo, path, query, port and the trailing root dot."""
    if not isinstance(raw, str):
        raise _invalid("domain must be a string")

    candidate = raw.strip()
    if not candidate:
        raise _invalid("domain is empty")
    if any(ch.isspace() for ch in candidate):
        raise _invalid("domain must not contain whitespace")

    try:
        parsed = urlsplit(candidate if "://" in candidate else f"//{candidate}")
        host = parsed.hostname
    except ValueError as exc:  # malformed IPv6 literal, invalid port, ...
        raise _invalid(f"unparsable target ({exc})") from exc

    return (host or "").strip().rstrip(".").lower()


def _reject_reserved(host: str) -> None:
    if host in BLOCKED_HOSTNAMES:
        raise _blocked("localhost is not a public scan target")
    for suffix in BLOCKED_SUFFIXES:
        if host.endswith(suffix):
            raise _blocked(f"reserved/internal suffix is not allowed: {suffix}")


def _to_ascii(host: str) -> str:
    """Reject IP literals, then IDNA-encode non-ASCII labels (UTS#46 via stdlib)."""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise _blocked("IP literal targets are not allowed")

    if host.isascii():
        return host

    try:
        return host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError) as exc:
        raise _invalid("domain is not a valid IDN") from exc


def _validate_hostname(host: str) -> None:
    if not host:
        raise _invalid("domain is empty")
    if len(host) > MAX_HOSTNAME_LENGTH:
        raise _invalid(f"domain exceeds {MAX_HOSTNAME_LENGTH} characters")

    labels = host.split(".")
    if len(labels) < 2:
        raise _invalid("domain must contain at least one dot (e.g. example.com)")

    for label in labels:
        if not label:
            raise _invalid("domain contains an empty label")
        if len(label) > MAX_LABEL_LENGTH:
            raise _invalid(f"label exceeds {MAX_LABEL_LENGTH} characters")
        if not LABEL_PATTERN.match(label):
            raise _invalid(f"invalid label: {label!r}")

    if not TLD_PATTERN.match(labels[-1]):
        raise _invalid("top-level domain must be 2-63 ASCII letters")


def normalize_and_validate_domain(raw: str) -> str:
    """Return the canonical ASCII hostname for ``raw`` or raise ``ValueError``.

    >>> normalize_and_validate_domain(" HTTPS://Example.COM:8443/path?q=1 ")
    'example.com'
    """
    host = _hostname_from(raw)
    _reject_reserved(host)
    ascii_host = _to_ascii(host)
    _reject_reserved(ascii_host)
    _validate_hostname(ascii_host)
    return ascii_host
