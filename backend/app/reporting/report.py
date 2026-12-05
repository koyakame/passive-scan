"""T1 full report: unmasked evidence plus technical remediation, joined on read.

The origin always computes and stores the complete :class:`ScanResult`, so a
report is a **promotion plus a deterministic re-render**: the tier is forced to
``T1`` (evidence visible, ``technical_spec`` / ``verification_step`` populated)
and the localized packet is rendered from the trilingual rule dictionary. The
stored job is never mutated and no rescan is triggered (architecture §9).

``build_sample_report`` answers the public preview from a fixed ``example.com``
fixture: a pinned ``job_id`` / ``scanned_at`` and the offline observation
profile, so there is no network call, no clock read and no way to leak a real
scan.
"""

from __future__ import annotations

from typing import Final

from app.checks.observations import EXAMPLE_DOMAIN
from app.rendering.renderer import render_localized_report
from app.schemas.scan import CheckResult, Locale, ScanResult, Tier
from app.workers.mock_scanner import build_mock_result

#: The presentation tier a report is always served in.
REPORT_TIER: Final[Tier] = "T1"

#: Public preview id: ``GET /api/v1/reports/sample`` never touches a job store.
SAMPLE_SCAN_ID: Final[str] = "sample"

#: Fixed fixture identity — constant output for a constant request (schema: UUID).
SAMPLE_JOB_ID: Final[str] = "00000000-0000-4000-8000-000000000000"
SAMPLE_SCANNED_AT: Final[str] = "2026-01-01T00:00:00Z"

#: Locale of the public preview when the caller does not choose one.
SAMPLE_LOCALE: Final[Locale] = "en"


def build_report(result: ScanResult, *, locale: Locale) -> ScanResult:
    """Promote ``result`` to the T1 presentation and render it for ``locale``.

    Only the presentation fields change: ``tier``, ``locale``, the per-check
    ``masked`` flag and ``rendered``. Scores, evidence and ordering are copied
    verbatim, so the report is bit-for-bit reproducible from the stored job.
    A document whose evidence was already redacted stays redacted — un-masking is
    impossible by design, the origin stores the full evidence in the first place.
    """
    promoted = result.model_copy(
        update={
            "tier": REPORT_TIER,
            "locale": locale,
            "checks": [
                check.model_copy(update={"masked": False}) for check in result.checks
            ],
        }
    )
    return promoted.model_copy(
        update={"rendered": render_localized_report(promoted, locale=locale)}
    )


def build_sample_report(*, locale: Locale = SAMPLE_LOCALE) -> ScanResult:
    """Deterministic ``example.com`` report used by the public preview."""
    fixture = build_mock_result(
        job_id=SAMPLE_JOB_ID,
        domain=EXAMPLE_DOMAIN,
        tier=REPORT_TIER,
        locale=locale,
        scanned_at=SAMPLE_SCANNED_AT,
    )
    return build_report(fixture, locale=locale)


__all__ = [
    "REPORT_TIER",
    "SAMPLE_JOB_ID",
    "SAMPLE_LOCALE",
    "SAMPLE_SCAN_ID",
    "SAMPLE_SCANNED_AT",
    "build_report",
    "build_sample_report",
]
