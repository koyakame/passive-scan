"""AI gateway tests: routing modes, local timeout fallback and circuit breaker.

All HTTP traffic is served by ``httpx.MockTransport``; no network is touched.
"""

from __future__ import annotations

import httpx
import pytest

from app.ai_gateway import AiGateway, GatewayConfig, GatewayUnavailable

MESSAGES = [{"role": "user", "content": "hello"}]
LOCAL_HOST = "local.test"


def _completion(content: str) -> dict:
    return {"choices": [{"message": {"role": "assistant", "content": content}}]}


def _counters() -> dict:
    return {"local": 0, "cloud": 0}


def _transport(counters: dict, *, local_error: Exception | None = None) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == LOCAL_HOST:
            counters["local"] += 1
            if local_error is not None:
                raise local_error
            assert request.url.path == "/v1/chat/completions"
            return httpx.Response(200, json=_completion("local-ok"))

        counters["cloud"] += 1
        assert request.url.path == "/v1/chat/completions"
        assert request.headers["authorization"] == "Bearer test-key"
        return httpx.Response(200, json=_completion("cloud-ok"))

    return httpx.MockTransport(handler)


def _config(**overrides) -> GatewayConfig:
    base = {
        "mode": "cloud",
        "cloud_base_url": "http://cloud.test",
        "cloud_api_key": "test-key",
        "local_base_url": f"http://{LOCAL_HOST}:11434",
        "fallback_to_cloud": True,
        "local_timeout_ms": 200,
    }
    base.update(overrides)
    return GatewayConfig(**base)


async def test_cloud_mode_never_touches_the_local_endpoint():
    counters = _counters()
    async with httpx.AsyncClient(transport=_transport(counters)) as client:
        gateway = AiGateway(_config(), client=client)
        result = await gateway.chat("email_reply", MESSAGES)
    assert (result.provider, result.content, result.fallback) == ("cloud", "cloud-ok", False)
    assert counters == {"local": 0, "cloud": 1}
    assert gateway.metrics["ai_fallback"] == 0


async def test_local_timeout_falls_back_to_cloud():
    counters = _counters()
    transport = _transport(counters, local_error=httpx.ConnectTimeout("local inference timeout"))
    async with httpx.AsyncClient(transport=transport) as client:
        gateway = AiGateway(_config(mode="local"), client=client)
        result = await gateway.chat("email_reply", MESSAGES)
        metrics = dict(gateway.metrics)
    assert result.provider == "cloud"
    assert result.fallback is True
    assert result.content == "cloud-ok"
    assert counters == {"local": 1, "cloud": 1}
    assert metrics["ai_fallback"] == 1


async def test_local_failure_without_fallback_raises_gateway_unavailable():
    counters = _counters()
    transport = _transport(counters, local_error=httpx.ConnectError("connection refused"))
    async with httpx.AsyncClient(transport=transport) as client:
        gateway = AiGateway(_config(mode="local", fallback_to_cloud=False), client=client)
        with pytest.raises(GatewayUnavailable):
            await gateway.chat("email_reply", MESSAGES)
    assert counters["cloud"] == 0


async def test_hybrid_mode_routes_each_task():
    counters = _counters()
    routes = {"email_reply": "local:qwen2.5-7b-instruct", "text_chat": "cloud:gpt-4o-mini"}
    async with httpx.AsyncClient(transport=_transport(counters)) as client:
        gateway = AiGateway(_config(mode="hybrid", task_routes=routes), client=client)
        local_result = await gateway.chat("email_reply", MESSAGES)
        cloud_result = await gateway.chat("text_chat", MESSAGES)
    assert (local_result.provider, local_result.model) == ("local", "qwen2.5-7b-instruct")
    assert (cloud_result.provider, cloud_result.model) == ("cloud", "gpt-4o-mini")
    assert counters == {"local": 1, "cloud": 1}


async def test_local_success_keeps_the_circuit_closed():
    counters = _counters()
    async with httpx.AsyncClient(transport=_transport(counters)) as client:
        gateway = AiGateway(_config(mode="local"), client=client)
        first = await gateway.chat("text_chat", MESSAGES)
        second = await gateway.chat("text_chat", MESSAGES)
    assert first.content == second.content == "local-ok"
    assert counters == {"local": 2, "cloud": 0}


async def test_circuit_opens_after_repeated_local_failures_and_half_opens():
    counters = _counters()
    now = {"t": 0.0}
    transport = _transport(counters, local_error=httpx.ConnectTimeout("local inference timeout"))
    config = _config(mode="local", failure_threshold=2, circuit_open_seconds=30.0)
    async with httpx.AsyncClient(transport=transport) as client:
        gateway = AiGateway(config, client=client, clock=lambda: now["t"])
        for _ in range(4):
            result = await gateway.chat("text_chat", MESSAGES)
            assert result.provider == "cloud"
            assert result.fallback is True
        local_attempts_while_open = counters["local"]
        # After the open window elapses the breaker goes half-open and probes local again.
        now["t"] = 60.0
        await gateway.chat("text_chat", MESSAGES)
    assert local_attempts_while_open == 2
    assert counters["local"] == 3
    assert counters["cloud"] == 5
