"""Shared fixtures for the origin test suite.

Tests never open a Redis socket or reach the network: the job store is
:class:`~app.core.store.InMemoryJobStore`, DNS goes through :class:`FakeResolver`
and every AI call is served by ``httpx.MockTransport``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

#: The suite is offline by contract: the worker must never open a socket. Set
#: before any ``Settings()`` is built, so every fixture and the cached singleton
#: resolve the fixture observation profile instead of live probes.
os.environ.setdefault("PASSIVE_LOOKUPS_ENABLED", "false")

from app.core.config import Settings
from app.core.store import InMemoryJobStore
from app.main import create_app
from app.workers import worker

TEST_SECRET = "test-internal-secret"
PUBLIC_IP = "93.184.216.34"


class FakeResolver:
    """Deterministic DNS stub; unknown hosts resolve to a public address."""

    def __init__(
        self,
        mapping: dict[str, tuple[str, ...]] | None = None,
        default: tuple[str, ...] = (PUBLIC_IP,),
    ) -> None:
        self.mapping: dict[str, tuple[str, ...]] = dict(mapping or {})
        self.default = default
        self.calls: list[str] = []

    async def __call__(self, host: str) -> list[str]:
        self.calls.append(host)
        return list(self.mapping.get(host, self.default))


@dataclass
class Harness:
    """Everything a test needs to drive the origin API in-process."""

    app: Any
    store: InMemoryJobStore
    resolver: FakeResolver
    scans: list[tuple[str, str, str, str, str]] = field(default_factory=list)


@pytest.fixture
def settings() -> Settings:
    return Settings(
        app_env="test",
        internal_api_secret=TEST_SECRET,
        redis_url="redis://127.0.0.1:6379/0",
        worker_concurrency=2,
        scan_timeout_seconds=5,
    )


def build_harness(settings: Settings, *, inline: bool) -> Harness:
    store = InMemoryJobStore()
    resolver = FakeResolver()
    harness = Harness(app=None, store=store, resolver=resolver)

    async def enqueue(
        job_id: str, domain: str, tier: str, tenant_id: str, locale: str = "ja"
    ) -> None:
        harness.scans.append((job_id, domain, tier, tenant_id, locale))
        if inline:
            await worker.scan_job(
                {"job_store": store}, job_id, domain, tier, tenant_id, locale
            )

    harness.app = create_app(settings, job_store=store, enqueue_scan=enqueue, resolve=resolver)
    return harness


@pytest.fixture
def harness(settings: Settings) -> Harness:
    """Harness whose queue executes the worker job inline (synchronous completion)."""
    return build_harness(settings, inline=True)


@pytest.fixture
def queued_harness(settings: Settings) -> Harness:
    """Harness whose queue only records the job (the job stays ``queued``)."""
    return build_harness(settings, inline=False)


@pytest.fixture
async def client(harness: Harness):
    async with AsyncClient(
        transport=ASGITransport(app=harness.app), base_url="http://origin.test"
    ) as http_client:
        yield http_client


@pytest.fixture
async def queued_client(queued_harness: Harness):
    async with AsyncClient(
        transport=ASGITransport(app=queued_harness.app), base_url="http://origin.test"
    ) as http_client:
        yield http_client
