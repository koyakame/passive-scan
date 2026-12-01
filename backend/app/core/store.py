"""Job state storage for the async scan pipeline.

One Redis key per job — ``ps:job:{job_id}`` — holding a JSON document that the
API writes when it enqueues and the worker updates when it starts/finishes.
The key expires after ``RESULT_TTL_SECONDS`` so Redis stays a disposable cache
(no persistence is enabled in docker-compose).

``InMemoryJobStore`` is the network-free double used by the test suite.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any, Protocol, runtime_checkable

JOB_KEY_PREFIX = "ps:job:"
INFLIGHT_KEY_PREFIX = "ps:inflight:"

JobStatus = str
JOB_STATUSES = ("queued", "in_progress", "completed", "failed")
TERMINAL_STATUSES = frozenset({"completed", "failed"})


def job_key(job_id: str) -> str:
    """Redis key of one job document."""
    return f"{JOB_KEY_PREFIX}{job_id}"


def inflight_key(domain: str) -> str:
    """Redis key of the in-flight job of ``domain`` (hashed: domains are unbounded)."""
    digest = hashlib.sha256(domain.encode("utf-8")).hexdigest()
    return f"{INFLIGHT_KEY_PREFIX}{digest}"


def _text(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8")
    return str(value)


def new_job_id() -> str:
    return str(uuid.uuid4())


def initial_job(job_id: str, *, domain: str, tier: str, tenant_id: str) -> dict[str, Any]:
    """Fresh job document (``queued``, no result)."""
    return {
        "job_id": job_id,
        "status": "queued",
        "domain": domain,
        "tier": tier,
        "tenant_id": tenant_id,
        "result": None,
        "error_code": None,
    }


@runtime_checkable
class JobStore(Protocol):
    """Async contract shared by the Redis store and the in-memory double."""

    async def reserve(self, domain: str, job_id: str) -> str | None:
        """Claim ``domain`` for ``job_id``; return the id of a job already in flight."""
        ...

    async def release(self, domain: str, job_id: str) -> None: ...

    async def create(self, job_id: str, *, domain: str, tier: str, tenant_id: str) -> None: ...

    async def get(self, job_id: str) -> dict[str, Any] | None: ...

    async def mark_in_progress(self, job_id: str) -> None: ...

    async def complete(self, job_id: str, result: dict[str, Any]) -> None: ...

    async def fail(self, job_id: str, error_code: str = "INTERNAL_ERROR") -> None: ...

    async def ping(self) -> bool: ...


class InMemoryJobStore:
    """Network-free :class:`JobStore` used by tests and local smoke runs."""

    def __init__(self) -> None:
        self._jobs: dict[str, dict[str, Any]] = {}
        self._inflight: dict[str, str] = {}

    async def reserve(self, domain: str, job_id: str) -> str | None:
        existing = self._inflight.get(domain)
        if existing is not None:
            return existing
        self._inflight[domain] = job_id
        return None

    async def release(self, domain: str, job_id: str) -> None:
        if self._inflight.get(domain) == job_id:
            self._inflight.pop(domain, None)

    async def create(self, job_id: str, *, domain: str, tier: str, tenant_id: str) -> None:
        self._jobs[job_id] = initial_job(job_id, domain=domain, tier=tier, tenant_id=tenant_id)

    async def get(self, job_id: str) -> dict[str, Any] | None:
        record = self._jobs.get(job_id)
        if record is None:
            return None
        return json.loads(json.dumps(record))  # deep copy: callers never mutate state

    async def mark_in_progress(self, job_id: str) -> None:
        record = self._jobs.get(job_id)
        if record is not None:
            record["status"] = "in_progress"

    async def complete(self, job_id: str, result: dict[str, Any]) -> None:
        record = self._jobs.get(job_id)
        if record is not None:
            record["status"] = "completed"
            record["result"] = result
            record["error_code"] = None
            self._forget_inflight(record, job_id)

    async def fail(self, job_id: str, error_code: str = "INTERNAL_ERROR") -> None:
        record = self._jobs.get(job_id)
        if record is not None:
            record["status"] = "failed"
            record["result"] = None
            record["error_code"] = error_code
            self._forget_inflight(record, job_id)

    def _forget_inflight(self, record: dict[str, Any], job_id: str) -> None:
        """Terminal job → free its domain so a rescan can be queued."""
        domain = str(record.get("domain") or "")
        if domain and self._inflight.get(domain) == job_id:
            self._inflight.pop(domain, None)

    async def ping(self) -> bool:
        return True


class RedisJobStore:
    """Production :class:`JobStore` (``redis.asyncio.Redis`` or ``arq.ArqRedis``)."""

    def __init__(self, redis: Any, *, ttl_seconds: int = 3600) -> None:
        self._redis = redis
        self._ttl = int(ttl_seconds)

    async def reserve(self, domain: str, job_id: str) -> str | None:
        key = inflight_key(domain)
        created = await self._redis.set(key, job_id, nx=True, ex=self._ttl)
        if created:
            return None
        existing = await self._redis.get(key)
        return _text(existing) if existing is not None else job_id

    async def release(self, domain: str, job_id: str) -> None:
        key = inflight_key(domain)
        existing = await self._redis.get(key)
        if existing is not None and _text(existing) == job_id:
            await self._redis.delete(key)

    async def create(self, job_id: str, *, domain: str, tier: str, tenant_id: str) -> None:
        await self._write(job_id, initial_job(job_id, domain=domain, tier=tier, tenant_id=tenant_id))

    async def get(self, job_id: str) -> dict[str, Any] | None:
        raw = await self._redis.get(job_key(job_id))
        if raw is None:
            return None
        text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else str(raw)
        try:
            data = json.loads(text)
        except ValueError:
            return None  # corrupted/foreign value: behave like a missing job
        return data if isinstance(data, dict) else None

    async def mark_in_progress(self, job_id: str) -> None:
        await self._patch(job_id, status="in_progress")

    async def complete(self, job_id: str, result: dict[str, Any]) -> None:
        record = await self.get(job_id)
        await self._patch(job_id, status="completed", result=result, error_code=None)
        await self._forget_inflight(record, job_id)

    async def fail(self, job_id: str, error_code: str = "INTERNAL_ERROR") -> None:
        record = await self.get(job_id)
        await self._patch(job_id, status="failed", result=None, error_code=error_code)
        await self._forget_inflight(record, job_id)

    async def _forget_inflight(self, record: dict[str, Any] | None, job_id: str) -> None:
        domain = str((record or {}).get("domain") or "")
        if domain:
            await self.release(domain, job_id)

    async def ping(self) -> bool:
        try:
            return bool(await self._redis.ping())
        except Exception:  # noqa: BLE001 - health probes report, never raise
            return False

    async def _patch(self, job_id: str, **fields: Any) -> None:
        record = await self.get(job_id) or initial_job(
            job_id, domain="", tier="T0", tenant_id="default"
        )
        record.update(fields)
        await self._write(job_id, record)

    async def _write(self, job_id: str, record: dict[str, Any]) -> None:
        payload = json.dumps(record, separators=(",", ":"), sort_keys=True)
        await self._redis.set(job_key(job_id), payload, ex=self._ttl)
