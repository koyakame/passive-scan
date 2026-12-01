"""Worker tests: deterministic mock scan, schema gate, job lifecycle, ARQ wiring."""

from __future__ import annotations

import importlib
import inspect

import pytest

from app.core.config import Settings
from app.core.store import InMemoryJobStore
from app.scoring.registry import SCHEMA_VERSION
from app.workers import worker
from app.workers.mock_scanner import MOCK_STATUSES, build_mock_result

JOB_ID = "12345678-1234-5678-1234-567812345678"
FIXED_TS = "2026-01-01T00:00:00Z"
SCAN_PATH_MODULES = (
    "app.main",
    "app.api.v1.scans",
    "app.workers.worker",
    "app.workers.mock_scanner",
    "app.scoring.engine",
    "app.scoring.masker",
)


def _document() -> dict:
    return build_mock_result(
        job_id=JOB_ID, domain="example.com", scanned_at=FIXED_TS
    ).model_dump(mode="json")


def test_mock_scan_is_deterministic_and_complete():
    first = _document()
    assert first == _document()
    assert first["scanned_at"] == FIXED_TS
    assert first["schema_version"] == SCHEMA_VERSION
    assert len(first["checks"]) == 20
    assert sum(check["points_max"] for check in first["checks"]) == 100
    statuses = {check["id"]: check["status"] for check in first["checks"]}
    for check_id, status in MOCK_STATUSES.items():
        assert statuses[check_id] == status
    assert first["summary"]["applied_caps"] == []  # the mock table never trips a cap
    worker.validate_scan_result(first)


def test_schema_gate_rejects_an_incomplete_document():
    document = _document()
    document["checks"] = document["checks"][:-1]
    with pytest.raises(worker.ScanResultInvalid):
        worker.validate_scan_result(document)


async def test_scan_job_persists_a_completed_result():
    store = InMemoryJobStore()
    await store.create(JOB_ID, domain="example.com", tier="T0", tenant_id="default")

    document = await worker.scan_job({"job_store": store}, JOB_ID, "example.com", "T0", "default")

    record = await store.get(JOB_ID) or {}
    assert record["status"] == "completed"
    assert record["result"] == document
    assert record["error_code"] is None
    assert len(record["result"]["checks"]) == 20


async def test_infrastructure_failure_marks_the_job_failed(monkeypatch):
    store = InMemoryJobStore()
    await store.create(JOB_ID, domain="example.com", tier="T0", tenant_id="default")

    def boom(**kwargs):
        raise RuntimeError("scanner exploded")

    monkeypatch.setattr(worker, "build_mock_result", boom)
    with pytest.raises(RuntimeError):
        await worker.scan_job({"job_store": store}, JOB_ID, "example.com")

    record = await store.get(JOB_ID) or {}
    assert (record["status"], record["error_code"], record["result"]) == (
        "failed",
        "INTERNAL_ERROR",
        None,
    )


class FakePool:
    """``ArqRedis`` double that records enqueued jobs."""

    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.closed = False

    async def enqueue_job(self, name: str, *args, **kwargs) -> str:
        self.calls.append((name, args, kwargs))
        return "queued"

    async def aclose(self) -> None:
        self.closed = True


async def test_arq_queue_enqueues_the_scan_job(settings):
    pool = FakePool()
    queue = worker.ArqJobQueue(pool=pool, settings=settings)
    await queue(JOB_ID, "example.com", "T0", "default")
    assert pool.calls == [
        (
            worker.SCAN_JOB_NAME,
            (JOB_ID, "example.com", "T0", "default", "ja"),
            {"_job_id": JOB_ID},
        )
    ]
    await queue.aclose()
    assert pool.closed is True


def test_worker_settings_follow_the_runtime_config(settings: Settings):
    settings_cls = worker.build_worker_settings(settings)
    assert settings_cls.functions == [worker.scan_job]
    assert settings_cls.max_jobs == settings.worker_concurrency
    assert settings_cls.job_timeout == settings.scan_timeout_seconds
    assert settings_cls.redis_settings.host == "127.0.0.1"
    assert settings_cls.redis_settings.port == 6379


def test_scan_path_never_imports_the_ai_gateway():
    for name in SCAN_PATH_MODULES:
        source = inspect.getsource(importlib.import_module(name))
        assert "ai_gateway" not in source, name
