"""AI Gateway (OpenAI-compatible over ``httpx``) — cloud / hybrid / local routing.

This package is the *only* AI egress in the codebase and is deliberately off the
scan path: ``app.main``, ``app.workers`` and ``app.scoring`` never import it.
Vendor SDKs are forbidden; the wire format is OpenAI's
``POST /v1/chat/completions``.

* :mod:`app.ai_gateway.base`          — contracts, config, exceptions;
* :mod:`app.ai_gateway.openai_compat` — the HTTP transport;
* :mod:`app.ai_gateway.router`        — routing, cloud fallback, circuit breaker.
"""

from __future__ import annotations

from app.ai_gateway.base import (
    ChatResult,
    GatewayConfig,
    GatewayError,
    GatewayUnavailable,
)
from app.ai_gateway.openai_compat import OpenAICompatibleTransport, chat_completions_url
from app.ai_gateway.router import AiGateway

__all__ = [
    "AiGateway",
    "ChatResult",
    "GatewayConfig",
    "GatewayError",
    "GatewayUnavailable",
    "OpenAICompatibleTransport",
    "chat_completions_url",
]
