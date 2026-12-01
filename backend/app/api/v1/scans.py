"""Scan intake and polling (``/api/v1/scans``), edge-only via ``X-Internal-Secret``.

Pipeline: tier gate → target normalization + SSRF guard → per-domain in-flight
dedup → enqueue → ``202``. The caller polls ``GET /api/v1/scans/{job_id}`` until
the status is terminal and receives the **complete** (unmasked) result: masking
is a presentation concern owned by the edge, so an upgrade never needs a rescan.
"""

from __future__ import annotations

import logging
from typing import Any, cast

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.core.security import settings_from_request, verify_internal_secret
from app.core.ssrf import ERROR_DNS_RESOLUTION_FAILED, validate_target
from app.core.store import JOB_STATUSES, JobStore, new_job_id
from app.core.validators import ERROR_SSRF_BLOCKED, DomainValidationError
from app.rendering.renderer import render_localized_report
from app.schemas.scan import (
    JobStatus,
    Locale,
    ScanJobAccepted,
    ScanJobStatusResponse,
    ScanRequest,
    ScanResult,
    Tier,
)

logger = logging.getLogger(__name__)

SCANS_PREFIX = "/api/v1/scans"
POLL_URL_TEMPLATE = f"{SCANS_PREFIX}/{{job_id}}"

ERROR_TIER_DISABLED = "TIER_DISABLED"
ERROR_JOB_NOT_FOUND = "JOB_NOT_FOUND"
ERROR_QUEUE_UNAVAILABLE = "QUEUE_UNAVAILABLE"
ERROR_INTERNAL = "INTERNAL_ERROR"

router = APIRouter(
    prefix=SCANS_PREFIX, tags=["scans"], dependencies=[Depends(verify_internal_secret)]
)


def _detail(error_code: str, message: str, **extra: Any) -> dict[str, Any]:
    return {"error_code": error_code, "message": message, **extra}


def _status_of(record: dict[str, Any]) -> JobStatus:
    """Stored status, clamped to the public enum (foreign keys map to ``queued``)."""
    value = str(record.get("status") or "queued")
    return cast(JobStatus, value if value in JOB_STATUSES else "queued")


def _poll_url(job_id: str) -> str:
    return POLL_URL_TEMPLATE.format(job_id=job_id)


def _http_status_for(error: DomainValidationError) -> int:
    if error.code == ERROR_SSRF_BLOCKED:
        return status.HTTP_403_FORBIDDEN
    if error.code == ERROR_DNS_RESOLUTION_FAILED:
        return status.HTTP_502_BAD_GATEWAY
    return status.HTTP_400_BAD_REQUEST


def _rerendered(stored_result: Any, locale: Locale | None) -> Any:
    """Re-render ``rendered`` for ``locale``; the stored job is never mutated."""
    if locale is None or stored_result is None:
        return stored_result
    stored = ScanResult.model_validate(stored_result)
    rendered = render_localized_report(stored, locale=locale)
    return stored.model_copy(update={"locale": locale, "rendered": rendered}).model_dump(mode="json")


@router.post("", status_code=status.HTTP_202_ACCEPTED, response_model=ScanJobAccepted)
async def enqueue_scan(payload: ScanRequest, request: Request) -> ScanJobAccepted:
    """Queue a scan for ``payload.domain`` (T0 by default)."""
    settings = settings_from_request(request)
    if not settings.tier_enabled(payload.tier):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=_detail(ERROR_TIER_DISABLED, f"{payload.tier} is not enabled", tier=payload.tier),
        )

    try:
        domain = await validate_target(payload.domain, request.app.state.resolve_host)
    except DomainValidationError as exc:
        logger.info("scan_target_rejected code=%s", exc.code)
        raise HTTPException(
            status_code=_http_status_for(exc), detail=_detail(exc.code, exc.message)
        ) from exc

    store: JobStore = request.app.state.job_store
    job_id = new_job_id()
    inflight = await store.reserve(domain, job_id)
    if inflight is not None and inflight != job_id:
        existing = await store.get(inflight) or {}
        logger.info("scan_attached_to_inflight_job")
        return ScanJobAccepted(
            job_id=inflight,
            status=_status_of(existing),
            domain=str(existing.get("domain") or domain),
            tier=cast(Tier, existing.get("tier") or payload.tier),
            poll_url=_poll_url(inflight),
        )

    await store.create(
        job_id, domain=domain, tier=payload.tier, tenant_id=payload.tenant_id
    )
    try:
        await request.app.state.enqueue_scan(
            job_id, domain, payload.tier, payload.tenant_id, payload.locale
        )
    except Exception:
        logger.exception("scan_enqueue_failed job_id=%s", job_id)
        await store.fail(job_id, ERROR_INTERNAL)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=_detail(ERROR_QUEUE_UNAVAILABLE, "the scan queue is unavailable"),
        ) from None

    record = await store.get(job_id) or {}
    return ScanJobAccepted(
        job_id=job_id,
        status=_status_of(record),
        domain=domain,
        tier=payload.tier,
        poll_url=_poll_url(job_id),
    )


@router.get("/{job_id}", response_model=ScanJobStatusResponse)
async def get_scan(
    job_id: str,
    request: Request,
    locale: Locale | None = Query(
        default=None, description="Re-render the localized remediation packet in this locale."
    ),
) -> ScanJobStatusResponse:
    """Job status plus the full result once the job is terminal.

    ``?locale=`` re-renders ``result.rendered`` from the stored (unmasked) document,
    so switching language never triggers a rescan and never mutates the job.
    """
    store: JobStore = request.app.state.job_store
    record = await store.get(job_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=_detail(ERROR_JOB_NOT_FOUND, "unknown job id"),
        )
    return ScanJobStatusResponse(
        job_id=str(record.get("job_id") or job_id),
        status=_status_of(record),
        domain=record.get("domain") or None,
        tier=cast(Tier | None, record.get("tier") or None),
        result=_rerendered(record.get("result"), locale),
        error_code=record.get("error_code") or None,
    )
