"""FastAPI application factory for the Passive Scan origin.

Routes:
  * ``GET  /healthz``               — public liveness + enabled axes.
  * ``GET  /readyz``                — readiness (job store ``PING``).
  * ``POST /api/v1/scans``          — ``X-Internal-Secret`` + SSRF guard + per-domain
                                      in-flight dedup; enqueues an ARQ job; ``202``.
  * ``GET  /api/v1/scans/{job_id}`` — ``X-Internal-Secret``; status and, once
                                      terminal, the complete (unmasked) result.
  * ``GET  /api/v1/reports/{scan_id}`` — ``X-Internal-Secret``; T1 full report
                                      (unmasked evidence + technical steps), with
                                      a deterministic ``sample`` fixture.

The origin exposes no public docs and no ``/openapi.json``: the only client is the
Cloudflare edge reached through the Tunnel.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Awaitable, Callable

from fastapi import FastAPI

from app import __version__
from app.api.v1 import health, reports, scans
from app.core.config import Settings, get_settings
from app.core.ssrf import Resolver
from app.core.store import JobStore, RedisJobStore
from app.workers.worker import ArqJobQueue

logger = logging.getLogger(__name__)

#: ``(job_id, domain, tier, tenant_id, locale) -> None`` (ARQ enqueue or an inline test double).
EnqueueScan = Callable[[str, str, str, str, str], Awaitable[None]]


def create_app(
    settings: Settings | None = None,
    *,
    job_store: JobStore | None = None,
    enqueue_scan: EnqueueScan | None = None,
    resolve: Resolver | None = None,
) -> FastAPI:
    """Build the origin API. Tests inject an in-memory store and an inline enqueuer."""
    if (job_store is None) != (enqueue_scan is None):
        raise ValueError("job_store and enqueue_scan must be provided together")

    resolved_settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        queue: ArqJobQueue | None = None
        if application.state.job_store is None:
            # Only the production path touches Redis, and only on startup (never at import).
            queue = ArqJobQueue(settings=resolved_settings)
            pool = await queue.connect()
            application.state.job_store = RedisJobStore(
                pool, ttl_seconds=resolved_settings.result_ttl_seconds
            )
            application.state.enqueue_scan = queue
            application.state.redis_pool = pool
        try:
            yield
        finally:
            if queue is not None:
                await queue.aclose()
                application.state.job_store = None
                application.state.enqueue_scan = None
                application.state.redis_pool = None

    application = FastAPI(
        title="Passive Scan Origin API",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    application.state.settings = resolved_settings
    application.state.job_store = job_store
    application.state.enqueue_scan = enqueue_scan
    application.state.resolve_host = resolve
    application.state.redis_pool = None
    application.include_router(health.router)
    application.include_router(scans.router)
    application.include_router(reports.router)
    return application


#: ASGI entry point referenced by ``uvicorn app.main:app``.
app = create_app()
