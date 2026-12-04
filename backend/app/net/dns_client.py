"""Async DNS lookups (dnspython) with normalized records and clean degradation.

Every lookup returns a :class:`DnsResult` — never an exception:

| ``status``    | meaning                                             |
|---------------|-----------------------------------------------------|
| ``OK``        | records present                                     |
| ``NOANSWER``  | NODATA (name exists, no record of that type)         |
| ``NXDOMAIN``  | name does not exist                                 |
| ``TIMEOUT``   | resolver timed out (``error = DNS_TIMEOUT``)         |
| ``ERROR``     | any other resolver failure (``error = DNS_FAILURE``) |

``ad_flag`` is the resolver's Authenticated Data bit, the passive signal used by
``DOM_DNSSEC_STATUS``. Records are normalized to plain strings so checks stay
deterministic and evidence stays JSON-serializable.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any, Final, Iterable

import dns.asyncresolver
import dns.exception
import dns.flags
import dns.resolver

STATUS_OK: Final[str] = "OK"
STATUS_NOANSWER: Final[str] = "NOANSWER"
STATUS_NXDOMAIN: Final[str] = "NXDOMAIN"
STATUS_TIMEOUT: Final[str] = "TIMEOUT"
STATUS_ERROR: Final[str] = "ERROR"

ERROR_DNS_TIMEOUT: Final[str] = "DNS_TIMEOUT"
ERROR_DNS_FAILURE: Final[str] = "DNS_FAILURE"

#: Statuses that mean "we could not observe the zone" (degrade to ``NA``).
DEGRADED_STATUSES: Final[frozenset[str]] = frozenset({STATUS_TIMEOUT, STATUS_ERROR})


@dataclass(frozen=True, slots=True)
class DnsResult:
    """Normalized outcome of one DNS query."""

    records: tuple[str, ...] = ()
    ad_flag: bool = False
    status: str = STATUS_OK
    error: str | None = None

    @property
    def found(self) -> bool:
        """True when at least one record of the requested type exists."""
        return bool(self.records)

    @property
    def degraded(self) -> bool:
        """True when the lookup failed for infrastructure reasons (not NXDOMAIN)."""
        return self.status in DEGRADED_STATUSES


def parse_mx_record(record: str) -> tuple[int, str]:
    """``"10 mail.example.com"`` -> ``(10, "mail.example.com")`` (Null MX -> ``""``)."""
    preference, _, host = record.partition(" ")
    try:
        preference_value = int(preference)
    except ValueError:
        preference_value = 0
    return preference_value, host.strip().rstrip(".").lower()


def parse_caa_record(record: str) -> tuple[int, str, str]:
    """``"0 issue letsencrypt.org"`` -> ``(0, "issue", "letsencrypt.org")``."""
    flags, _, remainder = record.partition(" ")
    tag, _, value = remainder.partition(" ")
    try:
        flags_value = int(flags)
    except ValueError:
        flags_value = -1
    return flags_value, tag.strip().lower(), value.strip()


def _text(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def _normalize(rdtype: str, rrset: Iterable[Any]) -> tuple[str, ...]:
    """Flatten a dnspython rrset into stable, sorted JSON-friendly strings."""
    records: list[str] = []
    for rdata in rrset:
        if rdtype == "TXT":
            records.append("".join(_text(part) for part in rdata.strings).strip())
        elif rdtype == "MX":
            records.append(f"{rdata.preference} {_text(rdata.exchange).rstrip('.').lower()}")
        elif rdtype in ("A", "AAAA"):
            records.append(_text(rdata.address))
        elif rdtype == "CNAME":
            records.append(_text(rdata.target).rstrip(".").lower())
        elif rdtype == "NS":
            records.append(_text(rdata.target).rstrip(".").lower())
        elif rdtype == "CAA":
            records.append(
                f"{rdata.flags} {_text(rdata.tag).strip().lower()} {_text(rdata.value).strip()}"
            )
        elif rdtype == "DS":
            records.append(f"DS {rdata.key_tag} {rdata.algorithm} {rdata.digest_type}")
        elif rdtype == "DNSKEY":
            records.append(f"DNSKEY {rdata.flags} {rdata.protocol} {rdata.algorithm}")
        else:  # pragma: no cover - defensive, every rdtype above is covered
            records.append(_text(rdata))
    return tuple(sorted(records))


def _merge_status(results: Iterable[DnsResult]) -> str:
    """Precedence for a merged lookup: real answer > NODATA > NXDOMAIN > failure."""
    statuses = {result.status for result in results}
    for candidate in (STATUS_OK, STATUS_NOANSWER, STATUS_NXDOMAIN, STATUS_TIMEOUT, STATUS_ERROR):
        if candidate in statuses:
            return candidate
    return STATUS_NXDOMAIN


class AsyncDnsClient:
    """Thin async wrapper around :class:`dns.asyncresolver.Resolver`."""

    def __init__(self, *, timeout: float = 5.0, resolver: Any | None = None) -> None:
        self._timeout = timeout
        self._resolver = resolver or dns.asyncresolver.Resolver()
        self._resolver.timeout = timeout
        self._resolver.lifetime = timeout

    async def query_txt(self, name: str) -> DnsResult:
        return await self._query(name, "TXT")

    async def query_mx(self, name: str) -> DnsResult:
        return await self._query(name, "MX")

    async def query_a_aaaa(self, name: str) -> DnsResult:
        """A and AAAA answers merged into one result (``ad_flag`` from either)."""
        results = await asyncio.gather(self._query(name, "A"), self._query(name, "AAAA"))
        records = tuple(sorted({record for result in results for record in result.records}))
        return DnsResult(
            records=records,
            ad_flag=any(result.ad_flag for result in results),
            status=STATUS_OK if records else _merge_status(results),
            error=next((result.error for result in results if result.error), None),
        )

    async def query_cname(self, name: str) -> DnsResult:
        return await self._query(name, "CNAME")

    async def query_ns(self, name: str) -> DnsResult:
        return await self._query(name, "NS")

    async def query_caa(self, name: str) -> DnsResult:
        return await self._query(name, "CAA")

    async def query_ds_dnskey(self, name: str) -> DnsResult:
        """DS + DNSKEY merged; records keep their type prefix (``DS ...``)."""
        ds, dnskey = await asyncio.gather(self._query(name, "DS"), self._query(name, "DNSKEY"))
        records = tuple(sorted((*ds.records, *dnskey.records)))
        return DnsResult(
            records=records,
            ad_flag=ds.ad_flag or dnskey.ad_flag,
            status=STATUS_OK if records else _merge_status((ds, dnskey)),
            error=ds.error or dnskey.error,
        )

    async def _query(self, name: str, rdtype: str) -> DnsResult:
        """One lookup; NXDOMAIN, NODATA, timeout and failures are all values."""
        try:
            answer = await self._resolver.resolve(name, rdtype, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            return DnsResult(status=STATUS_NXDOMAIN)
        except (dns.exception.Timeout, asyncio.TimeoutError):
            return DnsResult(status=STATUS_TIMEOUT, error=ERROR_DNS_TIMEOUT)
        except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            return DnsResult(status=STATUS_NOANSWER)
        except Exception:  # noqa: BLE001 - any resolver failure degrades the check
            return DnsResult(status=STATUS_ERROR, error=ERROR_DNS_FAILURE)

        rrset = getattr(answer, "rrset", None)
        if rrset is None:
            return DnsResult(status=STATUS_NOANSWER)

        flags = getattr(getattr(answer, "response", None), "flags", 0)
        return DnsResult(
            records=_normalize(rdtype, rrset),
            ad_flag=bool(flags & dns.flags.AD),
            status=STATUS_OK,
        )


__all__ = [
    "DEGRADED_STATUSES",
    "ERROR_DNS_FAILURE",
    "ERROR_DNS_TIMEOUT",
    "STATUS_ERROR",
    "STATUS_NOANSWER",
    "STATUS_NXDOMAIN",
    "STATUS_OK",
    "STATUS_TIMEOUT",
    "AsyncDnsClient",
    "DnsResult",
    "parse_caa_record",
    "parse_mx_record",
]
