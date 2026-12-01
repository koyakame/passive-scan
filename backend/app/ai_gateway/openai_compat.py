"""OpenAI-compatible transport (``POST /v1/chat/completions``) over ``httpx``.

This module is the *only* place that speaks to an AI endpoint. It knows nothing
about routing, fallback or circuit breaking — those live in
:mod:`app.ai_gateway.router`. Vendor SDKs are forbidden: the wire format is
OpenAI's, so cloud (DeepSeek / Vertex AI) and local (Ollama / llama.cpp / exo)
endpoints are interchangeable.

Transport-level failures (refused, reset, timeout) are re-raised untouched
because the router must distinguish them: a failing *local* call falls back to
cloud, a failing *cloud* call is mapped to :class:`GatewayError`.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

import httpx

from app.ai_gateway.base import GatewayError, GatewayUnavailable


def chat_completions_url(base_url: str) -> str:
    """Append the OpenAI-compatible path to ``base_url`` (idempotent for ``/v1`` bases)."""
    base = base_url.strip().rstrip("/")
    if base.endswith("/v1"):
        return f"{base}/chat/completions"
    return f"{base}/v1/chat/completions"


class OpenAICompatibleTransport:
    """Single-shot chat completion call against one base URL."""

    def __init__(self, client: httpx.AsyncClient | None = None) -> None:
        self._client = client
        self._owns_client = client is None

    async def aclose(self) -> None:
        """Close the HTTP client only when this transport created it."""
        if self._owns_client and self._client is not None:
            await self._client.aclose()
            self._client = None

    async def chat(
        self,
        base_url: str,
        *,
        api_key: str,
        model: str,
        messages: Sequence[Mapping[str, Any]],
        temperature: float,
        timeout_seconds: float,
    ) -> str:
        """Return the assistant message content, or raise :class:`GatewayError`."""
        base = base_url.strip()
        if not base:
            raise GatewayUnavailable("endpoint is not configured", code="AI_ENDPOINT_MISSING")

        headers = {"content-type": "application/json"}
        if api_key:
            headers["authorization"] = f"Bearer {api_key}"
        payload = {
            "model": model,
            "messages": [dict(message) for message in messages],
            "temperature": temperature,
        }

        client = await self._ensure_client()
        response = await client.post(
            chat_completions_url(base),
            json=payload,
            headers=headers,
            timeout=timeout_seconds,
        )
        response.raise_for_status()

        try:
            content = response.json()["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise GatewayError(
                f"malformed provider response: {type(exc).__name__}", code="AI_PROVIDER_ERROR"
            ) from exc
        return str(content)

    async def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient()
        return self._client


__all__ = ["OpenAICompatibleTransport", "chat_completions_url"]
