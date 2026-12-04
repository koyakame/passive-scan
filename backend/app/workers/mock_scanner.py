"""Offline fixture path (``USE_MOCK_SCANNER``) and the Step 2 fixtures.

Production runs :func:`app.checks.observations.collect_observations`; both paths
feed the same :func:`app.checks.pipeline.build_result`, so a fixture document can
never differ in shape from a live one. The fixture profile is constant - it is
never derived from the domain name - and carries ``source="fixture"``.
"""

from __future__ import annotations

from typing import Final, Mapping

from app.checks.observations import (
    EXAMPLE_DOMAIN,
    DomainObservations,
    fixture_observations,
)
from app.checks.pipeline import build_checks, build_result, derive_statuses, utc_timestamp
from app.schemas.scan import CheckResult, Locale, ScanResult
from app.scoring.registry import Status

#: Status profile of the fixed offline fixture (keeps the Step 2 fixtures stable).
MOCK_STATUSES: Final[dict[str, Status]] = derive_statuses(fixture_observations(EXAMPLE_DOMAIN))


def build_mock_checks(
    domain: str,
    statuses: Mapping[str, Status] | None = None,
    observations: DomainObservations | None = None,
) -> list[CheckResult]:
    """One :class:`CheckResult` per registry entry, in canonical order."""
    return build_checks(observations or fixture_observations(domain), statuses)


def build_mock_result(
    *,
    job_id: str,
    domain: str,
    tier: str = "T0",
    tenant_id: str = "default",
    locale: Locale = "ja",
    cached: bool = False,
    scanned_at: str | None = None,
    statuses: Mapping[str, Status] | None = None,
    observations: DomainObservations | None = None,
) -> ScanResult:
    """Assemble a fixture (or caller-supplied) :class:`ScanResult`."""
    return build_result(
        job_id=job_id,
        domain=domain,
        observations=observations if observations is not None else fixture_observations(domain),
        tier=tier,
        tenant_id=tenant_id,
        locale=locale,
        cached=cached,
        scanned_at=scanned_at,
        statuses=statuses,
    )


__all__ = [
    "MOCK_STATUSES",
    "build_mock_checks",
    "build_mock_result",
    "utc_timestamp",
]
