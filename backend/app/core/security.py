"""Internal-call authentication for the origin API.

The only caller of ``/api/v1/*`` is the Cloudflare edge (Pages Functions) which
reaches the origin through the Tunnel and signs every request with the shared
``X-Internal-Secret`` header. The comparison is constant time so the header
cannot be recovered by timing the endpoint.
"""

from __future__ import annotations

import hmac
from typing import Annotated

from fastapi import Header, HTTPException, Request, status

from app.core.config import Settings

INTERNAL_SECRET_HEADER = "X-Internal-Secret"

ERROR_UNAUTHORIZED = "UNAUTHORIZED"
ERROR_SECRET_NOT_CONFIGURED = "INTERNAL_SECRET_NOT_CONFIGURED"


def secrets_match(expected: str, provided: str | None) -> bool:
    """Constant-time comparison; an empty expected secret never matches."""
    if not expected or not provided:
        return False
    return hmac.compare_digest(expected.encode("utf-8"), provided.encode("utf-8"))


def settings_from_request(request: Request) -> Settings:
    """``app.state.settings`` is set by :func:`app.main.create_app`."""
    settings = getattr(request.app.state, "settings", None)
    if not isinstance(settings, Settings):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error_code": "SETTINGS_UNAVAILABLE", "message": "application settings missing"},
        )
    return settings


async def verify_internal_secret(
    request: Request,
    x_internal_secret: Annotated[str | None, Header(alias=INTERNAL_SECRET_HEADER)] = None,
) -> None:
    """FastAPI dependency guarding every non-public route.

    Fails closed: when ``INTERNAL_API_SECRET`` is unset the origin rejects every
    request in *all* environments (stricter than "reject in non-test
    environments"), so a misconfigured deployment can never become an open API.
    """
    settings = settings_from_request(request)

    if not settings.internal_api_secret:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": ERROR_SECRET_NOT_CONFIGURED,
                "message": "INTERNAL_API_SECRET is not configured on the origin",
            },
        )

    if not secrets_match(settings.internal_api_secret, x_internal_secret):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": ERROR_UNAUTHORIZED,
                "message": "invalid or missing X-Internal-Secret",
            },
        )
