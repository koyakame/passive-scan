"""Certificate Transparency subdomain inventory from the public crt.sh API.

The JSON export of ``crt.sh`` lists every logged certificate whose names match
the query. From it we keep three cheap, public signals:

* how many distinct names the zone has ever exposed (``unique_names``),
* how many certificates were issued in the last 90 and 365 days - the 365-day
  counter is cumulative, so it always includes the last 90 days,
* whether any logged name is a wildcard.

A wildcard is reported neutrally: CDNs such as Cloudflare issue wildcard edge
certificates by default, so wildcard presence alone is not a finding. Only
issuance churn or subdomain sprawl crosses the ``WARN`` threshold.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Final

import httpx

from app.net.http_client import build_async_client

#: Public JSON export of the CT log search (same query the rule dict documents).
CT_LOG_URL: Final[str] = "https://crt.sh/"

#: WARN thresholds (inclusive upper bound is still PASS).
RECENT_WINDOW_DAYS: Final[int] = 90
YEAR_WINDOW_DAYS: Final[int] = 365
CT_SUBDOMAIN_WARN_THRESHOLD: Final[int] = 50


@dataclass(frozen=True, slots=True)
class CtProfile:
    """Aggregated CT-log signals for one zone."""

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
    """Aggregate the crt.sh JSON rows; ``None`` when the payload is not a list."""
    if not isinstance(rows, list):
        return None
    reference = now or datetime.now(timezone.utc)
    names: set[str] = set()
    wildcards: set[str] = set()
    recent_90d = 0
    recent_365d = 0
    for row in rows:
        if not isinstance(row, dict):
            continue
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
        unique_names=len(names),
        recent_90d=recent_90d,
        recent_365d=recent_365d,
        wildcard_names=tuple(sorted(wildcards)),
    )


async def ct_profile(
    domain: str, *, transport: httpx.AsyncBaseTransport | None = None
) -> CtProfile | None:
    """Query crt.sh for ``domain``; any failure degrades to ``None`` (``NA``)."""
    if not domain:
        return None
    try:
        async with build_async_client(transport=transport) as client:
            response = await client.get(
                CT_LOG_URL, params={"q": f"%.{domain}", "output": "json"}
            )
    except Exception:  # noqa: BLE001 - an unreachable log only degrades the check
        return None
    if response.status_code != httpx.codes.OK:
        return None
    try:
        rows = response.json()
    except Exception:  # noqa: BLE001 - crt.sh sometimes answers with an HTML error page
        return None
    return summarize_ct_rows(rows)


__all__ = [
    "CT_LOG_URL",
    "CT_SUBDOMAIN_WARN_THRESHOLD",
    "CtProfile",
    "RECENT_WINDOW_DAYS",
    "YEAR_WINDOW_DAYS",
    "ct_profile",
    "summarize_ct_rows",
]
