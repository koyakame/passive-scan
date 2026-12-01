"""Routing, cloud fallback and the local circuit breaker.

Routing (``AI_GATEWAY_MODE``): ``cloud`` = everything on the cloud endpoint,
``local`` = everything on the local endpoint (private LAN / Tailscale),
``hybrid`` = per-task ``task_routes`` entries (``local:<model>`` /
``cloud:<model>``).

Circuit breaker: a local call that times out or fails at the transport level is
retried transparently on the cloud endpoint when ``fallback_to_cloud`` is on and
``ai_fallback`` is incremented. After ``failure_threshold`` consecutive local
failures the local route is held open for ``circuit_open_seconds`` and skipped
(half-open afterwards).

The scan path never imports this package: AI failures cannot mutate a
``scan_result``.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Callable, Mapping, Sequence

import httpx

from app.ai_gateway.base import (
    DEFAULT_CLOUD_MODEL,
    ChatResult,
    GatewayConfig,
    GatewayError,
    GatewayUnavailable,
    Provider,
)
from app.ai_gateway.openai_compat import OpenAICompatibleTransport

logger = logging.getLogger(__name__)

#: Transport failures that make a *local* call fall back to cloud.
LOCAL_FAILURE_EXCEPTIONS = (httpx.TimeoutException, httpx.TransportError)


class AiGateway:
    """Thin async client: routing, timeouts, fallback and circuit breaking."""

    def __init__(
        self,
        config: GatewayConfig,
        *,
        client: httpx.AsyncClient | None = None,
        transport: OpenAICompatibleTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config
        self._transport = transport or OpenAICompatibleTransport(client=client)
        self._clock = clock
        self._local_failures = 0
        self._local_open_until = 0.0
        self.metrics: dict[str, int] = {"ai_calls": 0, "ai_fallback": 0, "ai_errors": 0}

    async def aclose(self) -> None:
        await self._transport.aclose()

    # -- public API --------------------------------------------------------
    async def chat(
        self,
        task: str,
        messages: Sequence[Mapping[str, Any]],
        *,
        model: str | None = None,
        temperature: float = 0.2,
    ) -> ChatResult:
        """Answer ``messages`` for ``task``, falling back to cloud when needed."""
        provider, routed_model = self._config.route(task)
        chosen_model = model or routed_model
        self.metrics["ai_calls"] += 1

        if provider == "local":
            if self._local_circuit_open():
                return await self._fallback_to_cloud(
                    task, messages, temperature, reason="circuit_open"
                )
            try:
                result = await self._call(
                    "local", messages, chosen_model, temperature,
                    self._config.local_timeout_seconds(),
                )
            except LOCAL_FAILURE_EXCEPTIONS as exc:
                self._record_local_failure()
                logger.warning("ai_local_failure task=%s reason=%s", task, type(exc).__name__)
                return await self._fallback_to_cloud(
                    task, messages, temperature, reason="local_failure"
                )
            self._record_local_success()
            return result

        return await self._call_cloud(messages, chosen_model, temperature)

    # -- internals ---------------------------------------------------------
    async def _call_cloud(
        self,
        messages: Sequence[Mapping[str, Any]],
        model: str,
        temperature: float,
    ) -> ChatResult:
        try:
            return await self._call(
                "cloud", messages, model, temperature, self._config.request_timeout_seconds
            )
        except httpx.HTTPError as exc:
            self.metrics["ai_errors"] += 1
            raise GatewayError(
                f"cloud call failed: {type(exc).__name__}", code="AI_CLOUD_ERROR"
            ) from exc
        except GatewayError:
            self.metrics["ai_errors"] += 1
            raise

    async def _fallback_to_cloud(
        self,
        task: str,
        messages: Sequence[Mapping[str, Any]],
        temperature: float,
        *,
        reason: str,
    ) -> ChatResult:
        if not self._config.fallback_to_cloud or not self._config.base_url_for("cloud"):
            self.metrics["ai_errors"] += 1
            raise GatewayUnavailable(
                f"local inference unavailable ({reason}) and cloud fallback is disabled",
                code="AI_LOCAL_UNAVAILABLE",
            )
        self.metrics["ai_fallback"] += 1
        logger.info("ai_fallback task=%s reason=%s", task, reason)
        result = await self._call_cloud(messages, DEFAULT_CLOUD_MODEL, temperature)
        return ChatResult(
            content=result.content,
            provider=result.provider,
            model=result.model,
            fallback=True,
            latency_ms=result.latency_ms,
        )

    async def _call(
        self,
        provider: Provider,
        messages: Sequence[Mapping[str, Any]],
        model: str,
        temperature: float,
        timeout_seconds: float,
    ) -> ChatResult:
        base_url = self._config.base_url_for(provider)
        if not base_url:
            raise GatewayUnavailable(
                f"{provider} endpoint is not configured", code="AI_ENDPOINT_MISSING"
            )

        api_key = self._config.cloud_api_key if provider == "cloud" else ""
        started = self._clock()
        content = await self._transport.chat(
            base_url,
            api_key=api_key,
            model=model,
            messages=messages,
            temperature=temperature,
            timeout_seconds=timeout_seconds,
        )
        latency_ms = int((self._clock() - started) * 1000)
        return ChatResult(content=content, provider=provider, model=model, latency_ms=latency_ms)

    def _local_circuit_open(self) -> bool:
        return self._clock() < self._local_open_until

    def _record_local_failure(self) -> None:
        self._local_failures += 1
        if self._local_failures >= self._config.failure_threshold:
            self._local_open_until = self._clock() + self._config.circuit_open_seconds

    def _record_local_success(self) -> None:
        self._local_failures = 0
        self._local_open_until = 0.0


__all__ = ["AiGateway", "LOCAL_FAILURE_EXCEPTIONS"]
