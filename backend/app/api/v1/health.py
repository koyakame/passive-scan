"""Liveness and readiness probes.

``/healthz`` is public (the Tunnel health check and the container probe) and
returns the three capability axes — booleans only, never a secret.
``/readyz`` additionally pings the job store and answers ``503`` when Redis is
unreachable, so a rolling restart can be observed.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request, Response, status

from app import __version__
from app.core.security import settings_from_request

router = APIRouter(tags=["health"])


@router.get("/healthz")
async def healthz(request: Request) -> dict[str, Any]:
    """Public liveness probe: build identity + enabled axes."""
    settings = settings_from_request(request)
    return {
        "status": "ok",
        "version": __version__,
        "app_env": settings.app_env,
        "capabilities": settings.capabilities(),
    }


@router.get("/readyz")
async def readyz(request: Request, response: Response) -> dict[str, Any]:
    """Readiness probe: the job store must answer ``PING``."""
    store = request.app.state.job_store
    ready = store is not None and await store.ping()
    if not ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return {"status": "ready" if ready else "degraded", "job_store": bool(ready)}
