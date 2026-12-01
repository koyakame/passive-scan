"""Deterministic stand-in for the 20 check plugins (replaced in Step 3).

The skeleton must already produce a document that is indistinguishable, in
*shape*, from a real scan: 20 checks from :mod:`app.scoring.registry`, points and
grades from :mod:`app.scoring.engine`, and a ``scanned_at`` timestamp that is
recorded but never used for a decision.

The mocked outcome is a constant table keyed by check id — no randomness, so the
same domain always yields the same document. No cap fires on this table, which
keeps the Step 2 fixtures stable while Step 4 adds cap coverage.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Final, Mapping

from app.schemas.scan import CheckResult, Locale, ScanResult
from app.scoring.engine import calculate_scan_summary, points_for
from app.scoring.registry import CHECK_REGISTRY, SCHEMA_VERSION, Status

#: Deterministic outcome per check; anything absent is a ``PASS``.
#: Keyed by the canonical registry ids and deliberately cap-free: no
#: ``WEB_TLS_CERT_VALIDITY`` / ``DOM_RDAP_EXPIRY_LOCK`` / ``MAIL_SPF_EXISTS`` +
#: ``MAIL_DMARC_EXISTS`` pair is ``FAIL``, so the Step 2 fixtures stay stable.
MOCK_STATUSES: Final[dict[str, Status]] = {
    "MAIL_SPF_SYNTAX_POLICY": "WARN",
    "MAIL_DMARC_POLICY": "FAIL",
    "MAIL_MTA_STS_TLS": "WARN",
    "WEB_HEADER_CSP": "WARN",
    "WEB_HEADER_CLICKJACK_MIME": "FAIL",
    "WEB_INFO_LEAK_HEADERS": "WARN",
    "DOM_DNSSEC_STATUS": "WARN",
    "DOM_PUBLIC_TRUST_FILES": "FAIL",
}


def utc_timestamp() -> str:
    """ISO 8601 UTC with a ``Z`` suffix (the shared schema requires it)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def mock_evidence(check_id: str, status: Status, domain: str) -> dict[str, Any]:
    """Facts a real plugin would return: what was observed and how to fix it."""
    return {
        "domain": domain,
        "observed": {"status": status.lower(), "source": "mock"},
        "vendor_instruction": {
            "action_summary": f"Mock remediation summary for {check_id}",
            "technical_spec": f"# {check_id} remediation on {domain}",
        },
    }


def build_mock_checks(domain: str, statuses: Mapping[str, Status] | None = None) -> list[CheckResult]:
    """One :class:`CheckResult` per registry entry, in canonical order."""
    table: Mapping[str, Status] = statuses or MOCK_STATUSES
    checks: list[CheckResult] = []
    for spec in CHECK_REGISTRY:
        status: Status = table.get(spec.id, "PASS")
        checks.append(
            CheckResult(
                id=spec.id,
                category=spec.category,
                status=status,
                points_earned=points_for(status, spec.points_max),
                points_max=spec.points_max,
                assignee_role=spec.assignee_role,
                evidence=mock_evidence(spec.id, status, domain),
                masked=False,
                duration_ms=0,
                error=None,
            )
        )
    return checks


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
) -> ScanResult:
    """Assemble a complete, schema-conformant :class:`ScanResult`."""
    checks = build_mock_checks(domain, statuses)
    return ScanResult(
        schema_version=SCHEMA_VERSION,
        job_id=job_id,
        domain=domain,
        tier=tier,  # type: ignore[arg-type]
        tenant_id=tenant_id,
        locale=locale,
        scanned_at=scanned_at or utc_timestamp(),
        cached=cached,
        summary=calculate_scan_summary(checks),
        checks=checks,
    )


__all__ = [
    "MOCK_STATUSES",
    "build_mock_checks",
    "build_mock_result",
    "mock_evidence",
    "utc_timestamp",
]
