"""ARQ worker bootstrap and scan job execution.

The worker computes the 20-check document, validates it against
``shared/schemas/scan_result.schema.json`` and only then persists it, so a
contract violation can never reach the edge cache. Nothing in this module (or in
``mock_scanner``) imports the AI gateway: the scan path is 100% deterministic.

Job lifecycle: ``queued`` (API) → ``in_progress`` → ``completed`` | ``failed``.
A failing *check* degrades to ``NA`` inside a completed result; ``failed`` is
reserved for infrastructure errors.
"""

from __future__ import annotations

import json
import logging
from functools import lru_cache
from pathlib import Path
from typing import Any, Mapping

from arq.connections import ArqRedis, RedisSettings, create_pool
from jsonschema import Draft202012Validator

from app.core.config import Settings, get_settings, resolve_shared_dir
from app.checks.observations import (
    DomainObservations,
    collect_observations,
    fixture_observations,
    unavailable_observations,
)
from app.core.store import JobStore, RedisJobStore
from app.rendering.renderer import render_localized_report
from app.schemas.scan import Locale
from app.workers.mock_scanner import build_mock_result

SCAN_JOB_NAME = "scan_job"

#: Contract path relative to the repository's ``shared/`` directory.
SCAN_RESULT_SCHEMA_RELPATH = "schemas/scan_result.schema.json"

logger = logging.getLogger(__name__)


class ScanResultInvalid(RuntimeError):
    """The assembled document violates ``scan_result.schema.json``."""


def scan_result_schema_path() -> Path:
    """Absolute path of the shared contract, valid on host and inside Docker.

    Delegating to :func:`app.core.config.resolve_shared_dir` keeps the lookup
    independent of the file layout (``<repo>/backend/app`` vs ``/app/app``), and
    resolving it lazily means importing this module never requires the read-only
    ``shared/`` mount to be present.
    """
    path = resolve_shared_dir() / SCAN_RESULT_SCHEMA_RELPATH
    if not path.is_file():
        raise FileNotFoundError(f"scan_result schema not found at {path}")
    return path


@lru_cache(maxsize=1)
def scan_result_validator() -> Draft202012Validator:
    schema = json.loads(scan_result_schema_path().read_text(encoding="utf-8"))
    return Draft202012Validator(schema)


def validate_scan_result(result: Mapping[str, Any]) -> None:
    """Raise :class:`ScanResultInvalid` when ``result`` breaks the shared contract."""
    errors = sorted(
        scan_result_validator().iter_errors(dict(result)), key=lambda error: list(error.absolute_path)
    )
    if not errors:
        return
    detail = "; ".join(
        f"{'/'.join(map(str, error.absolute_path)) or '<root>'}: {error.message}"
        for error in errors[:3]
    )
    raise ScanResultInvalid(detail)


async def resolve_observations(domain: str, settings: Settings) -> DomainObservations:
    """Passive observations for ``domain``: live probes, or the offline fixture.

    ``USE_MOCK_SCANNER`` (and the offline test suite) take the fixed fixture so no
    network is touched; production runs the real DNS/HTTP/TLS probes. Any
    unexpected failure degrades to ``unavailable`` (every check ``NA``) instead of
    failing the job, so a transient timeout never loses the whole scan.
    """
    if settings.use_mock_scanner or not settings.passive_lookups_enabled:
        return fixture_observations(domain)
    try:
        return await collect_observations(domain)
    except Exception:  # noqa: BLE001 - a probe failure must not fail the job
        logger.exception("observations_failed domain=%s", domain)
        return unavailable_observations(domain)


async def scan_job(
    ctx: dict[str, Any],
    job_id: str,
    domain: str,
    tier: str = "T0",
    tenant_id: str = "default",
    locale: Locale = "ja",
) -> dict[str, Any]:
    """ARQ job entry point: observe, evaluate, render, validate, persist."""
    store: JobStore = ctx["job_store"]
    settings: Settings = ctx.get("settings") or get_settings()
    await store.mark_in_progress(job_id)
    try:
        observations = await resolve_observations(domain, settings)
        result = build_mock_result(
            job_id=job_id,
            domain=domain,
            tier=tier,
            tenant_id=tenant_id,
            locale=locale,
            observations=observations,
        )
        result.rendered = render_localized_report(result, locale=locale)
        document = result.model_dump(mode="json")
        validate_scan_result(document)
    except Exception:
        logger.exception("scan_job_failed job_id=%s", job_id)
        await store.fail(job_id, "INTERNAL_ERROR")
        raise
    await store.complete(job_id, document)
    logger.info(
        "scan_job_finished job_id=%s domain=%s tier=%s locale=%s", job_id, domain, tier, locale
    )
    return document


class ArqJobQueue:
    """Callable that enqueues :func:`scan_job`; the Redis pool is created lazily."""

    def __init__(self, pool: ArqRedis | None = None, *, settings: Settings | None = None) -> None:
        self._pool = pool
        self._settings = settings or get_settings()

    async def connect(self) -> ArqRedis:
        """Explicitly open the Redis pool (called by the app lifespan)."""
        return await self._get_pool()

    async def _get_pool(self) -> ArqRedis:
        if self._pool is None:
            self._pool = await create_pool(RedisSettings.from_dsn(self._settings.redis_url))
        return self._pool

    async def __call__(
        self,
        job_id: str,
        domain: str,
        tier: str = "T0",
        tenant_id: str = "default",
        locale: Locale = "ja",
    ) -> None:
        pool = await self._get_pool()
        await pool.enqueue_job(
            SCAN_JOB_NAME, job_id, domain, tier, tenant_id, locale, _job_id=job_id
        )

    async def aclose(self) -> None:
        if self._pool is not None:
            await self._pool.aclose()
            self._pool = None


def build_worker_settings(settings: Settings | None = None) -> type:
    """ARQ ``WorkerSettings`` bound to the current runtime configuration."""
    resolved = settings or get_settings()

    class WorkerSettings:
        functions = [scan_job]
        redis_settings = RedisSettings.from_dsn(resolved.redis_url)
        max_jobs = resolved.worker_concurrency
        job_timeout = resolved.scan_timeout_seconds
        keep_result = resolved.result_ttl_seconds
        max_tries = 1

        @staticmethod
        async def on_startup(ctx: dict[str, Any]) -> None:
            ctx["job_store"] = RedisJobStore(
                ctx["redis"], ttl_seconds=resolved.result_ttl_seconds
            )

    return WorkerSettings


#: Entry point referenced by ``arq app.workers.worker.WorkerSettings``.
WorkerSettings = build_worker_settings()
