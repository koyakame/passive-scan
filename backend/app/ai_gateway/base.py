"""Gateway contracts shared by the router and the transport adapters.

Nothing here performs I/O: :class:`GatewayConfig` resolves a task to a
``(provider, model)`` pair, :class:`ChatResult` is the immutable answer, and the
exceptions carry a machine-readable ``code``. ``app.ai_gateway`` is the only AI
egress of the product and sits strictly off the scan path.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Mapping

Provider = Literal["cloud", "local"]
AIGatewayMode = Literal["cloud", "hybrid", "local"]

#: Task names are stable strings so the hybrid routes survive model changes.
SUPPORTED_TASKS: tuple[str, ...] = ("email_triage", "email_reply", "text_chat", "voice_chat")

DEFAULT_CLOUD_MODEL = "gpt-4o-mini"
DEFAULT_LOCAL_MODEL = "qwen2.5-7b-instruct"

#: Consulted only in ``hybrid`` mode. ``<provider>:<model>``.
DEFAULT_TASK_ROUTES: dict[str, str] = {
    task: f"cloud:{DEFAULT_CLOUD_MODEL}" for task in SUPPORTED_TASKS
}


class GatewayError(RuntimeError):
    """The gateway could not produce an answer."""

    def __init__(self, message: str, *, code: str = "AI_GATEWAY_ERROR") -> None:
        super().__init__(message)
        self.code = code


class GatewayUnavailable(GatewayError):
    """No usable provider (endpoint missing, circuit open without fallback)."""


@dataclass(frozen=True, slots=True)
class ChatResult:
    """One completion plus the routing decision that produced it."""

    content: str
    provider: Provider
    model: str
    fallback: bool = False
    latency_ms: int = 0


@dataclass(frozen=True, slots=True)
class GatewayConfig:
    """Routing, timeouts and circuit-breaker knobs (config-only switching)."""

    mode: AIGatewayMode = "cloud"
    cloud_base_url: str = ""
    cloud_api_key: str = ""
    local_base_url: str = ""
    fallback_to_cloud: bool = True
    local_timeout_ms: int = 3000
    request_timeout_seconds: float = 5.0
    task_routes: Mapping[str, str] = field(default_factory=dict)
    failure_threshold: int = 3
    circuit_open_seconds: float = 30.0

    @classmethod
    def from_settings(cls, settings: Any) -> "GatewayConfig":
        """Build the config from :class:`app.core.config.Settings` (no secrets logged)."""
        return cls(
            mode=settings.ai_gateway_mode,
            cloud_base_url=settings.cloud_ai_base_url,
            cloud_api_key=settings.cloud_ai_api_key,
            local_base_url=settings.local_ai_base_url,
            fallback_to_cloud=settings.ai_fallback_to_cloud,
            local_timeout_ms=settings.local_ai_timeout_ms,
            request_timeout_seconds=float(
                getattr(settings, "external_call_timeout_seconds", 5.0)
            ),
            task_routes=dict(getattr(settings, "ai_task_routes", None) or DEFAULT_TASK_ROUTES),
        )

    def base_url_for(self, provider: Provider) -> str:
        """Configured endpoint of ``provider`` (empty string when unset)."""
        base = self.cloud_base_url if provider == "cloud" else self.local_base_url
        return base.strip()

    def route(self, task: str) -> tuple[Provider, str]:
        """Resolve ``task`` to ``(provider, model)`` for the configured mode."""
        if self.mode == "cloud":
            return "cloud", DEFAULT_CLOUD_MODEL
        if self.mode == "local":
            return "local", DEFAULT_LOCAL_MODEL

        target = self.task_routes.get(task, f"cloud:{DEFAULT_CLOUD_MODEL}")
        provider, _, model = target.partition(":")
        if provider not in ("cloud", "local") or not model:
            raise GatewayError(
                f"invalid task route for {task!r}", code="AI_ROUTE_INVALID"
            )
        return provider, model  # type: ignore[return-value]

    def local_timeout_seconds(self) -> float:
        """``local_timeout_ms`` as seconds, the hard deadline of a local call."""
        return max(self.local_timeout_ms, 1) / 1000


__all__ = [
    "AIGatewayMode",
    "ChatResult",
    "DEFAULT_CLOUD_MODEL",
    "DEFAULT_LOCAL_MODEL",
    "DEFAULT_TASK_ROUTES",
    "GatewayConfig",
    "GatewayError",
    "GatewayUnavailable",
    "Provider",
    "SUPPORTED_TASKS",
]
