"""DKIM selector discovery, including one hop of CNAME delegation.

Enterprise mail platforms do not publish the key on the customer's zone: the
selector is a ``CNAME`` into the provider (Microsoft 365's
``selector1._domainkey`` -> ``selector1-<tenant>._domainkey.<tenant>.onmicrosoft.com``,
SendGrid's ``s1._domainkey`` -> ``s1.domainkey.u<id>.wl<id>.sendgrid.net``,
Amazon SES's ``<token>._domainkey`` -> ``<token>.dkim.amazonses.com``). The TXT
record therefore only exists at the CNAME target, and a naive lookup would
report the domain as unsigned.

This module resolves a bounded list of well-known selectors, follows at most
one CNAME hop, and classifies the resulting ``v=DKIM1`` record. The delegation
target is kept on the profile so the evidence can show it without exposing key
material (``p=`` is always redacted downstream).
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
from typing import Final

from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key

from app.net.dns_client import AsyncDnsClient

#: Well-known selectors, probed concurrently (bounded, ordered by popularity).
DKIM_SELECTORS: Final[tuple[str, ...]] = (
    "google",
    "selector1",
    "selector2",
    "default",
    "s1",
    "s2",
    "k1",
    "mail",
    "dkim",
)

#: Minimum RSA key size accepted by ``MAIL_DKIM_CONFIG``.
MIN_RSA_BITS: Final[int] = 2048


@dataclass(frozen=True, slots=True)
class DkimProfile:
    """One published selector: where it lives and whether the key is usable."""

    selector: str
    key_type: str | None = None
    key_bits: int | None = None
    #: CNAME target when the selector is delegated to the mail provider.
    delegated_to: str | None = None
    #: True when a non-empty ``v=DKIM1`` record with a ``p=`` key was read.
    valid: bool = False

    @property
    def strong(self) -> bool:
        """PASS condition: a valid key that is Ed25519 or RSA >= 2048-bit."""
        if not self.valid:
            return False
        if (self.key_type or "").lower() == "ed25519":
            return True
        return self.key_bits is None or self.key_bits >= MIN_RSA_BITS


def _tags(record: str) -> dict[str, str]:
    """``v=DKIM1; k=rsa; p=ABC`` -> ``{"v": "DKIM1", "k": "rsa", "p": "ABC"}``."""
    tags: dict[str, str] = {}
    for part in record.split(";"):
        key, separator, value = part.partition("=")
        if separator:
            tags[key.strip().lower()] = value.strip()
    return tags


def _key_bits(public_key: str) -> int | None:
    """RSA modulus size of a base64 DER key, or ``None`` when unreadable."""
    if not public_key:
        return None
    try:
        der = base64.b64decode(public_key, validate=True)
        key = load_der_public_key(der)
    except Exception:  # noqa: BLE001 - an odd key encoding only hides the size badge
        return None
    return key.key_size if isinstance(key, rsa.RSAPublicKey) else None


def parse_dkim_record(record: str) -> tuple[str | None, int | None] | None:
    """``(key_type, key_bits)`` of a ``v=DKIM1`` record; ``None`` when unusable."""
    tags = _tags(record)
    if tags.get("v", "").upper() != "DKIM1" or not tags.get("p"):
        return None
    key_type = (tags.get("k") or "rsa").lower()
    if key_type == "ed25519":
        return key_type, None
    return key_type, _key_bits(tags["p"])


def profile_from_record(
    selector: str, record: str, *, delegated_to: str | None = None
) -> DkimProfile:
    """Classify one selector TXT record (invalid records still yield a profile)."""
    parsed = parse_dkim_record(record)
    if parsed is None:
        return DkimProfile(selector=selector, delegated_to=delegated_to, valid=False)
    key_type, key_bits = parsed
    return DkimProfile(
        selector=selector,
        key_type=key_type,
        key_bits=key_bits,
        delegated_to=delegated_to,
        valid=True,
    )


def is_dkim_record(record: str) -> bool:
    """Cheap pre-check so a CNAME target is only queried when needed."""
    return record.strip().lower().startswith("v=dkim1")


#: Each selector lookup is bounded so nine probes still fit in one scan.
DKIM_DNS_TIMEOUT_SECONDS: Final[float] = 4.0


async def _probe(
    domain: str, selector: str, client: AsyncDnsClient
) -> DkimProfile | None:
    """Resolve one selector: TXT first, then (one hop) the CNAME target."""
    name = f"{selector}._domainkey.{domain}"
    cname_result, txt_result = await asyncio.gather(
        client.query_cname(name), client.query_txt(name)
    )
    target = cname_result.records[0] if cname_result.records else None
    records = txt_result.records
    if target and not any(is_dkim_record(record) for record in records):
        # Delegated selector: the key lives at the provider's CNAME target.
        records = (await client.query_txt(target)).records
    record = next((item for item in records if is_dkim_record(item)), None)
    if record is not None:
        return profile_from_record(selector, record, delegated_to=target)
    if records:
        # A TXT record exists but is not a usable DKIM key.
        return DkimProfile(selector=selector, delegated_to=target, valid=False)
    return None


async def dkim_profile(
    domain: str, *, dns: AsyncDnsClient | None = None
) -> DkimProfile | None:
    """Best published selector of ``domain``, or ``None`` when none resolves.

    Selectors are probed concurrently; a strong key wins over a weak one, a weak
    key wins over an unusable record, and the first resolver in
    :data:`DKIM_SELECTORS` order breaks ties. ``None`` makes the check ``NA``.
    """
    if not domain:
        return None
    client = dns or AsyncDnsClient(timeout=DKIM_DNS_TIMEOUT_SECONDS)
    profiles = await asyncio.gather(
        *(_probe(domain, selector, client) for selector in DKIM_SELECTORS)
    )
    found = [profile for profile in profiles if profile is not None]
    if not found:
        return None
    for profile in found:
        if profile.strong:
            return profile
    for profile in found:
        if profile.valid:
            return profile
    return found[0]


__all__ = [
    "DKIM_DNS_TIMEOUT_SECONDS",
    "DKIM_SELECTORS",
    "MIN_RSA_BITS",
    "DkimProfile",
    "dkim_profile",
    "is_dkim_record",
    "parse_dkim_record",
    "profile_from_record",
]
