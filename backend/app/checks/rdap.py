"""Domain registration profile from RDAP (expiry + transfer lock).

``https://rdap.org/domain/<eTLD+1>`` is a bootstrap router: it answers with a
``302`` to the authoritative registry RDAP server, so the client used here must
follow redirects (bounded to three hops). The profile is only about public
registration data: expiry date, registrar and the EPP status list. A registry
that answers ``404`` or times out yields ``None`` and the matching check
degrades to ``NA`` instead of inventing a registration state.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Final

import httpx

from app.net.http_client import build_async_client

#: Bootstrap router; the response is a redirect to the authoritative server.
RDAP_LOOKUP_URL: Final[str] = "https://rdap.org/domain/{domain}"

#: A registration must still be valid for this long to count as healthy.
MIN_EXPIRY_DAYS: Final[int] = 30

#: EPP status that prevents an accidental or malicious transfer-out.
TRANSFER_LOCK_STATUS: Final[str] = "clienttransferprohibited"

#: Common multi-label public suffixes (the bootstrap query wants the eTLD+1).
#: Deliberately a small, stable table: no extra dependency on a PSL snapshot.
MULTI_LABEL_SUFFIXES: Final[frozenset[str]] = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.hk",
        "org.hk",
        "net.hk",
        "edu.hk",
        "gov.hk",
        "idv.hk",
        "com.au",
        "net.au",
        "org.au",
        "co.nz",
        "co.jp",
        "or.jp",
        "ne.jp",
        "com.sg",
        "com.tw",
        "com.cn",
    }
)


@dataclass(frozen=True, slots=True)
class RdapProfile:
    """Public registration facts of the eTLD+1 (``None`` = not readable)."""

    expiry: str | None = None
    days_remaining: int | None = None
    statuses: tuple[str, ...] = ()
    registrar: str | None = None

    @property
    def transfer_locked(self) -> bool:
        """True when the registrar published ``clientTransferProhibited``.

        RDAP answers use the EPP spelling with spaces in some registries
        (``client transfer prohibited``) and camelCase in others, so the status
        is compared with every non-letter removed.
        """
        normalized = {
            "".join(character for character in status.lower() if character.isalpha())
            for status in self.statuses
        }
        return TRANSFER_LOCK_STATUS in normalized

    @property
    def expiry_ok(self) -> bool:
        """True when the registration is at least :data:`MIN_EXPIRY_DAYS` away."""
        return self.days_remaining is not None and self.days_remaining >= MIN_EXPIRY_DAYS

    @property
    def compliant(self) -> bool:
        """PASS condition of ``DOM_RDAP_EXPIRY_LOCK``: valid expiry *and* lock."""
        return self.expiry_ok and self.transfer_locked


def registered_domain(domain: str) -> str:
    """``www.example.co.uk`` -> ``example.co.uk`` (best-effort eTLD+1)."""
    labels = [label for label in domain.strip().rstrip(".").lower().split(".") if label]
    if len(labels) < 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _parse_timestamp(value: object) -> datetime | None:
    """ISO 8601 event date -> aware UTC datetime; unreadable values -> ``None``."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _expiration_event(payload: dict[str, object]) -> str | None:
    events = payload.get("events")
    if not isinstance(events, list):
        return None
    for event in events:
        if not isinstance(event, dict):
            continue
        if str(event.get("eventAction", "")).lower() != "expiration":
            continue
        value = event.get("eventDate")
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _registrar(payload: dict[str, object]) -> str | None:
    """``fn`` (or handle) of the entity whose roles include ``registrar``."""
    entities = payload.get("entities")
    if not isinstance(entities, list):
        return None
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        roles = {str(role).lower() for role in entity.get("roles") or ()}
        if "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
            for item in vcard[1]:
                if (
                    isinstance(item, list)
                    and len(item) >= 4
                    and item[0] == "fn"
                    and isinstance(item[3], str)
                    and item[3].strip()
                ):
                    return item[3].strip()
        handle = entity.get("handle")
        if isinstance(handle, str) and handle.strip():
            return handle.strip()
    return None


def _statuses(payload: dict[str, object]) -> tuple[str, ...]:
    raw = payload.get("status")
    if not isinstance(raw, list):
        return ()
    return tuple(sorted({str(status) for status in raw if isinstance(status, str) and status}))


async def rdap_profile(
    domain: str, *, transport: httpx.AsyncBaseTransport | None = None
) -> RdapProfile | None:
    """Query the bootstrap router (following its 302) and normalize the answer."""
    target = registered_domain(domain)
    if not target:
        return None
    try:
        async with build_async_client(
            transport=transport,
            follow_redirects=True,
            headers={"accept": "application/rdap+json"},
        ) as client:
            response = await client.get(RDAP_LOOKUP_URL.format(domain=target))
    except Exception:  # noqa: BLE001 - an unreachable registry only degrades the check
        return None
    if response.status_code != httpx.codes.OK:
        return None
    try:
        payload = response.json()
    except Exception:  # noqa: BLE001 - a non-JSON body is not registration data
        return None
    if not isinstance(payload, dict):
        return None

    raw_expiry = _expiration_event(payload)
    expiry: str | None = None
    days_remaining: int | None = None
    expires = _parse_timestamp(raw_expiry)
    if expires is not None:
        expiry = expires.date().isoformat()
        days_remaining = (expires.date() - datetime.now(timezone.utc).date()).days
    return RdapProfile(
        expiry=expiry,
        days_remaining=days_remaining,
        statuses=_statuses(payload),
        registrar=_registrar(payload),
    )


__all__ = [
    "MIN_EXPIRY_DAYS",
    "MULTI_LABEL_SUFFIXES",
    "RDAP_LOOKUP_URL",
    "TRANSFER_LOCK_STATUS",
    "RdapProfile",
    "rdap_profile",
    "registered_domain",
]
