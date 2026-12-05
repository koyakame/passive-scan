"""T1 full report (``/api/v1/reports``), edge-only via ``X-Internal-Secret``.

The edge decides *who* may read a real report: it unlocks only when the caller
supplied the matching ``t1_unlock:<scan_id>`` token. The origin therefore stays a
pure reader — it loads the stored (unmasked) document, promotes it to the T1
presentation and re-renders it for the requested locale.

``scan_id == "sample"`` returns a fixed ``example.com`` fixture with no job-store
access, no network and no clock read, so the marketing preview can never expose a
customer scan.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.core.security import verify_internal_secret
from app.core.store import JobStore
from app.reporting.report import (
    SAMPLE_LOCALE,
    SAMPLE_SCAN_ID,
    build_report,
    build_sample_report,
)
from app.schemas.scan import Locale, ScanResult

REPORTS_PREFIX = "/api/v1/reports"
ERROR_REPORT_NOT_FOUND = "REPORT_NOT_FOUND"

router = APIRouter(
    prefix=REPORTS_PREFIX, tags=["reports"], dependencies=[Depends(verify_internal_secret)]
)


def _detail(error_code: str, message: str, **extra: Any) -> dict[str, Any]:
    return {"error_code": error_code, "message": message, **extra}


@router.get("/{scan_id}", response_model=ScanResult)
async def get_report(
    scan_id: str,
    request: Request,
    locale: Locale = Query(
        default=SAMPLE_LOCALE,
        description="Locale of the rendered remediation packet.",
    ),
) -> ScanResult:
    """Unmasked T1 report for ``scan_id`` (or the deterministic ``sample``)."""
    if scan_id == SAMPLE_SCAN_ID:
        return build_sample_report(locale=locale)

    store: JobStore = request.app.state.job_store
    record = await store.get(scan_id) or {}
    stored = record.get("result")
    if stored is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=_detail(ERROR_REPORT_NOT_FOUND, "no completed scan for this id"),
        )
    return build_report(ScanResult.model_validate(stored), locale=locale)
