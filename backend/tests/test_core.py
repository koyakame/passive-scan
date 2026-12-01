"""Unit tests for ``app.core``: config axes, internal auth, SSRF guard, job store."""

from __future__ import annotations

import pytest

from app.core.config import Settings
from app.core.security import secrets_match
from app.core.ssrf import ERROR_DNS_RESOLUTION_FAILED, is_blocked_ip, validate_target
from app.core.store import InMemoryJobStore, RedisJobStore, inflight_key, new_job_id
from app.core.validators import (
    ERROR_INVALID_DOMAIN,
    ERROR_SSRF_BLOCKED,
    DomainValidationError,
    normalize_and_validate_domain,
)

PUBLIC_IP = "93.184.216.34"
JOB_ID = "12345678-1234-5678-1234-567812345678"
SECRET = "test-internal-secret"

BLOCKED_ADDRESSES = [
    "127.0.0.1",
    "127.10.20.30",
    "10.1.2.3",
    "172.16.0.9",
    "192.168.0.1",
    "169.254.169.254",
    "100.64.0.1",
    "100.100.100.100",
    "0.0.0.0",
    "::1",
    "fd00::1",
    "fe80::1",
    "not-an-ip",
]
PUBLIC_ADDRESSES = ["93.184.216.34", "1.1.1.1", "8.8.4.4", "2606:4700:4700::1111"]


# --- config ---------------------------------------------------------------
def test_defaults_expose_t0_and_s0_only():
    settings = Settings(internal_api_secret=SECRET)
    assert settings.tier_enabled("T0") is True
    for tier in ("T1", "T2", "T3", "T9"):
        assert settings.tier_enabled(tier) is False
    assert settings.support_channels() == {"S0": True, "S1": False, "S2": False, "S3": False}


def test_support_channels_are_cumulative():
    channels = Settings(support_level="S2").support_channels()
    assert channels == {"S0": True, "S1": True, "S2": True, "S3": False}


def test_capabilities_never_leak_secrets():
    settings = Settings(
        internal_api_secret=SECRET,
        cloud_ai_api_key="sk-cloud",
        cloud_ai_base_url="https://api.deepseek.com",
    )
    rendered = repr(settings.capabilities())
    assert SECRET not in rendered
    assert "sk-cloud" not in rendered
    assert settings.capabilities()["ai_gateway"]["cloud_configured"] is True


# --- internal auth --------------------------------------------------------
def test_secret_comparison_is_exact_and_fails_closed():
    assert secrets_match(SECRET, SECRET) is True
    assert secrets_match(SECRET, SECRET + "x") is False
    assert secrets_match(SECRET, SECRET[:-1]) is False
    assert secrets_match(SECRET, None) is False
    assert secrets_match("", SECRET) is False


# --- normalization --------------------------------------------------------
def test_normalize_strips_scheme_port_path_and_root_dot():
    assert normalize_and_validate_domain("  HTTPS://Example.COM.:443/path?q=1 ") == "example.com"


def test_normalize_encodes_idn():
    assert normalize_and_validate_domain("bücher.example") == "xn--bcher-kva.example"


@pytest.mark.parametrize(
    "raw", ["", "   ", "not_a_domain", "exa mple.com", "-bad.example.com", "example.123"]
)
def test_normalize_rejects_invalid_hostnames(raw: str) -> None:
    with pytest.raises(DomainValidationError) as excinfo:
        normalize_and_validate_domain(raw)
    assert excinfo.value.code == ERROR_INVALID_DOMAIN


@pytest.mark.parametrize(
    "raw",
    ["127.0.0.1", "10.0.0.1", "100.64.0.1", "[::1]", "localhost", "corp.local", "db.internal"],
)
def test_normalize_rejects_ip_literals_and_reserved_suffixes(raw: str) -> None:
    with pytest.raises(DomainValidationError) as excinfo:
        normalize_and_validate_domain(raw)
    assert excinfo.value.code == ERROR_SSRF_BLOCKED


# --- SSRF guard -----------------------------------------------------------
@pytest.mark.parametrize("address", BLOCKED_ADDRESSES)
def test_blocked_addresses(address: str) -> None:
    assert is_blocked_ip(address) is True


@pytest.mark.parametrize("address", PUBLIC_ADDRESSES)
def test_public_addresses(address: str) -> None:
    assert is_blocked_ip(address) is False


@pytest.mark.parametrize("address", BLOCKED_ADDRESSES[:12])
async def test_validate_target_blocks_private_resolution(address: str) -> None:
    async def resolver(host: str) -> list[str]:
        return [address]

    with pytest.raises(DomainValidationError) as excinfo:
        await validate_target("internal.example.com", resolve=resolver)
    assert excinfo.value.code == ERROR_SSRF_BLOCKED


async def test_validate_target_allows_public_resolution():
    async def resolver(host: str) -> list[str]:
        return [PUBLIC_IP]

    assert await validate_target("Example.com.", resolve=resolver) == "example.com"


async def test_validate_target_reports_dns_failure_separately():
    async def resolver(host: str) -> list[str]:
        raise OSError("resolver unavailable")

    with pytest.raises(DomainValidationError) as excinfo:
        await validate_target("example.com", resolve=resolver)
    assert excinfo.value.code == ERROR_DNS_RESOLUTION_FAILED


# --- job store ------------------------------------------------------------
async def test_in_memory_store_lifecycle_and_dedup():
    store = InMemoryJobStore()
    assert await store.reserve("example.com", JOB_ID) is None
    assert await store.reserve("example.com", new_job_id()) == JOB_ID

    await store.create(JOB_ID, domain="example.com", tier="T0", tenant_id="default")
    snapshot = await store.get(JOB_ID)
    assert snapshot is not None
    snapshot["status"] = "tampered"
    assert (await store.get(JOB_ID))["status"] == "queued"  # deep copy

    await store.fail(JOB_ID, "DNS_TIMEOUT")
    record = await store.get(JOB_ID) or {}
    assert (record["status"], record["error_code"]) == ("failed", "DNS_TIMEOUT")
    # a terminal job releases the domain so a rescan can be queued
    assert await store.reserve("example.com", "next-job") is None
    assert await store.ping() is True


class FakeRedis:
    """Minimal ``redis.asyncio`` double (``get``/``set``/``delete``/``ping``)."""

    def __init__(self) -> None:
        self.values: dict[str, str] = {}

    async def get(self, key: str) -> str | None:
        return self.values.get(key)

    async def set(self, key: str, value: str, ex: int | None = None, nx: bool = False):
        if nx and key in self.values:
            return None
        self.values[key] = value
        return True

    async def delete(self, key: str) -> int:
        return 1 if self.values.pop(key, None) is not None else 0

    async def ping(self) -> bool:
        return True


async def test_redis_job_store_round_trip_and_dedup():
    redis = FakeRedis()
    store = RedisJobStore(redis, ttl_seconds=60)
    assert await store.get(JOB_ID) is None
    assert await store.reserve("example.com", JOB_ID) is None
    assert await store.reserve("example.com", "another") == JOB_ID

    await store.create(JOB_ID, domain="example.com", tier="T0", tenant_id="default")
    await store.mark_in_progress(JOB_ID)
    assert (await store.get(JOB_ID))["status"] == "in_progress"

    await store.complete(JOB_ID, {"summary": {"raw_score": 100}})
    record = await store.get(JOB_ID) or {}
    assert record["status"] == "completed"
    assert record["result"]["summary"]["raw_score"] == 100
    assert inflight_key("example.com") not in redis.values
