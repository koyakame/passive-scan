"""Certificate Transparency subdomain inventory (crt.sh + CertSpotter fallback).

The JSON export of ``crt.sh`` lists every logged certificate whose names match
the query. From it we keep three cheap, public signals:

* how many certificates the zone has had logged (``total``) and how many
  distinct names it has ever exposed (``unique_names``),
* how many certificates were issued in the last 90 and 365 days - the 365-day
  counter is cumulative, so it always includes the last 90 days,
* whether any logged name is a wildcard.

A wildcard is reported neutrally: CDNs such as Cloudflare issue wildcard edge
certificates by default, so wildcard presence alone is not a finding. Only
issuance churn or subdomain sprawl crosses the ``WARN`` threshold.

The query is the bare domain (no ``%.`` prefix), so apex-only zones are covered
as well as zones with subdomain certificates; an empty JSON array is a *clean*
observation (no logged certificate), never a failed probe.

``crt.sh`` is a volunteer service that frequently answers ``429``/``502``/
``503``/``504`` or needs more than five seconds, so the probe waits up to
:data:`CT_LOG_TIMEOUT_SECONDS`, retries once after :data:`CT_RETRY_DELAY_SECONDS`
on a timeout or a transient status, and finally falls back to the CertSpotter
public API. Both sources feed the same :class:`CtProfile`, so only a failure of
*both* degrades the check to ``NA`` (the scan worker budget is 60s).
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Final

import httpx

from app.net.http_client import build_async_client

#: Public JSON export of the CT log search (same query the rule dict documents).
CT_LOG_URL: Final[str] = "https://crt.sh/"

#: crt.sh is slow under load; 2 x 12s + 1s delay still fits the 60s scan budget.
CT_LOG_TIMEOUT_SECONDS: Final[float] = 12.0

#: Pause before the single retry of the crt.sh query.
CT_RETRY_DELAY_SECONDS: Final[float] = 1.0

#: Statuses that signal a transient crt.sh failure worth one retry.
CT_RETRY_STATUSES: Final[frozenset[int]] = frozenset({429, 502, 503, 504})

#: Total attempts against crt.sh (initial call + one retry).
CT_MAX_ATTEMPTS: Final[int] = 2

#: Secondary public CT source, used only when crt.sh keeps failing.
CERTSPOTTER_URL: Final[str] = "https://api.certspotter.com/v1/issuances"

#: CertSpotter is fast; a short budget keeps the worst case bounded.
CERTSPOTTER_TIMEOUT_SECONDS: Final[float] = 6.0

#: Hard bound on the entries normalised from either source (payload is public
#: but unbounded; a huge zone must never inflate memory or CPU).
MAX_CT_ENTRIES_PARSED: Final[int] = 5000

#: WARN thresholds (inclusive upper bound is still PASS).
RECENT_WINDOW_DAYS: Final[int] = 90
YEAR_WINDOW_DAYS: Final[int] = 365
CT_SUBDOMAIN_WARN_THRESHOLD: Final[int] = 50


@dataclass(frozen=True, slots=True)
class CtProfile:
    """Aggregated CT-log signals for one zone."""

    total: int = 0
    unique_names: int = 0
    recent_90d: int = 0
    recent_365d: int = 0
    wildcard_names: tuple[str, ...] = ()

    @property
    def has_wildcard(self) -> bool:
        """True when at least one logged name is a wildcard (not a finding)."""
        return bool(self.wildcard_names)

    @property
    def sprawl(self) -> bool:
        """WARN condition: high issuance churn or a wide subdomain footprint."""
        return (
            self.recent_90d > CT_SUBDOMAIN_WARN_THRESHOLD
            or self.unique_names > CT_SUBDOMAIN_WARN_THRESHOLD
        )


def _parse_timestamp(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        try:
            parsed = datetime.strptime(text[:10], "%Y-%m-%d")
        except ValueError:
            return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _row_names(row: dict[str, object]) -> set[str]:
    names: set[str] = set()
    raw = row.get("name_value")
    if isinstance(raw, str):
        names.update(
            name.strip().lower().rstrip(".")
            for name in raw.splitlines()
            if name.strip()
        )
    common = row.get("common_name")
    if isinstance(common, str) and common.strip():
        names.add(common.strip().lower().rstrip("."))
    return names


def summarize_ct_rows(rows: object, *, now: datetime | None = None) -> CtProfile | None:
    """Aggregate the crt.sh JSON rows; ``None`` when the payload is not a list.

    An empty list is a valid observation - crt.sh answers ``[]`` for a zone with
    no logged certificate, which is a clean result and must not become ``NA``.
    At most :data:`MAX_CT_ENTRIES_PARSED` rows are normalised.
    """
    if not isinstance(rows, list):
        return None
    reference = now or datetime.now(timezone.utc)
    names: set[str] = set()
    wildcards: set[str] = set()
    total = 0
    recent_90d = 0
    recent_365d = 0
    for row in rows[:MAX_CT_ENTRIES_PARSED]:
        if not isinstance(row, dict):
            continue
        total += 1
        row_names = _row_names(row)
        names.update(row_names)
        wildcards.update(name for name in row_names if name.startswith("*."))
        issued = _parse_timestamp(row.get("not_before") or row.get("entry_timestamp"))
        if issued is None:
            continue
        age_days = max((reference - issued).days, 0)
        if age_days <= RECENT_WINDOW_DAYS:
            recent_90d += 1
            recent_365d += 1
        elif age_days <= YEAR_WINDOW_DAYS:
            recent_365d += 1
    return CtProfile(
        total=total,
        unique_names=len(names),
        recent_90d=recent_90d,
        recent_365d=recent_365d,
        wildcard_names=tuple(sorted(wildcards)),
    )


def _issuance_rows(payload: object) -> list[dict[str, object]] | None:
    """Normalise CertSpotter issuances into the crt.sh row shape (bounded).

    ``None`` when the payload is not a list, so the caller can tell a malformed
    answer from a zone without any issuance (``[]``).
    """
    if not isinstance(payload, list):
        return None
    rows: list[dict[str, object]] = []
    for issuance in payload[:MAX_CT_ENTRIES_PARSED]:
        if not isinstance(issuance, dict):
            continue
        row: dict[str, object] = {}
        dns_names = issuance.get("dns_names")
        if isinstance(dns_names, list):
            row["name_value"] = "\n".join(
                name for name in dns_names if isinstance(name, str) and name.strip()
            )
        not_before = issuance.get("not_before")
        if isinstance(not_before, str):
            row["not_before"] = not_before
        rows.append(row)
    return rows


def summarize_certspotter_issuances(
    issuances: object, *, now: datetime | None = None
) -> CtProfile | None:
    """Aggregate CertSpotter issuances into the same profile as the crt.sh rows."""
    return summarize_ct_rows(_issuance_rows(issuances), now=now)


async def _crt_sh_payload(
    client: httpx.AsyncClient, domain: str, *, retry_delay: float
) -> object | None:
    """crt.sh JSON for ``domain``; one retry on a timeout or a transient status.

    The query is the bare domain (no ``%.`` wildcard prefix), so apex/root
    certificates and subdomain certificates are both returned.
    """
    params = {"q": domain, "output": "json"}
    for attempt in range(CT_MAX_ATTEMPTS):
        is_last = attempt + 1 >= CT_MAX_ATTEMPTS
        try:
            response = await client.get(
                CT_LOG_URL, params=params, timeout=CT_LOG_TIMEOUT_SECONDS
            )
        except httpx.TimeoutException:
            if is_last:
                return None
            await asyncio.sleep(retry_delay)
            continue
        except Exception:  # noqa: BLE001 - a broken transport is not worth a retry
            return None
        if response.status_code in CT_RETRY_STATUSES:
            if is_last:
                return None
            await asyncio.sleep(retry_delay)
            continue
        if response.status_code != httpx.codes.OK:
            return None
        try:
            return response.json()
        except Exception:  # noqa: BLE001 - crt.sh sometimes answers with an HTML error page
            return None
    return None


async def _certspotter_payload(client: httpx.AsyncClient, domain: str) -> object | None:
    """CertSpotter issuance list for ``domain`` (apex + subdomains), bounded."""
    try:
        response = await client.get(
            CERTSPOTTER_URL,
            params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
            timeout=CERTSPOTTER_TIMEOUT_SECONDS,
        )
    except Exception:  # noqa: BLE001 - the fallback only degrades the check
        return None
    if response.status_code != httpx.codes.OK:
        return None
    try:
        return response.json()
    except Exception:  # noqa: BLE001 - a non-JSON error page is a failure, not a profile
        return None


async def ct_profile(
    domain: str,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    retry_delay: float = CT_RETRY_DELAY_SECONDS,
) -> CtProfile | None:
    """crt.sh first, CertSpotter as fallback; ``None`` only when both fail (``NA``)."""
    if not domain:
        return None
    try:
        async with build_async_client(
            transport=transport, timeout=CT_LOG_TIMEOUT_SECONDS
        ) as client:
            profile = summarize_ct_rows(
                await _crt_sh_payload(client, domain, retry_delay=retry_delay)
            )
            if profile is not None:
                return profile
            return summarize_certspotter_issuances(
                await _certspotter_payload(client, domain)
            )
    except Exception:  # noqa: BLE001 - an unreachable log only degrades the check
        return None


__all__ = [
    "CERTSPOTTER_TIMEOUT_SECONDS",
    "CERTSPOTTER_URL",
    "CT_LOG_TIMEOUT_SECONDS",
    "CT_LOG_URL",
    "CT_MAX_ATTEMPTS",
    "CT_RETRY_DELAY_SECONDS",
    "CT_RETRY_STATUSES",
    "CT_SUBDOMAIN_WARN_THRESHOLD",
    "CtProfile",
    "MAX_CT_ENTRIES_PARSED",
    "RECENT_WINDOW_DAYS",
    "YEAR_WINDOW_DAYS",
    "ct_profile",
    "summarize_certspotter_issuances",
    "summarize_ct_rows",
]
