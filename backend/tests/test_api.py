"""Origin API tests: health, internal auth, SSRF rejection, enqueue → worker → poll."""

from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.store import InMemoryJobStore
from app.main import create_app

TEST_SECRET = "test-internal-secret"
AUTH = {"X-Internal-Secret": TEST_SECRET}
UNKNOWN_JOB = "11111111-1111-1111-1111-111111111111"
PUBLIC_IP = "93.184.216.34"


async def test_healthz_is_public_and_lists_the_axes(client):
    response = await client.get("/healthz")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["capabilities"]["tiers"] == {"T0": True, "T1": False, "T2": False, "T3": False}
    assert body["capabilities"]["support"]["level"] == "S0"
    assert TEST_SECRET not in response.text


async def test_readyz_reports_the_job_store(client):
    response = await client.get("/readyz")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "job_store": True}


@pytest.mark.parametrize("headers", [{}, {"X-Internal-Secret": "wrong-secret"}])
async def test_scan_rejects_missing_or_wrong_secret(client, headers):
    response = await client.post("/api/v1/scans", json={"domain": "example.com"}, headers=headers)
    assert response.status_code == 401
    assert response.json()["detail"]["error_code"] == "UNAUTHORIZED"


async def test_polling_requires_the_secret(client):
    response = await client.get(f"/api/v1/scans/{UNKNOWN_JOB}")
    assert response.status_code == 401


@pytest.mark.parametrize("target", ["127.0.0.1", "10.0.0.1", "100.64.0.1", "[::1]"])
async def test_ip_literal_targets_are_blocked(client, harness, target):
    response = await client.post("/api/v1/scans", json={"domain": target}, headers=AUTH)
    assert response.status_code == 403
    assert response.json()["detail"]["error_code"] == "SSRF_BLOCKED"
    assert harness.scans == []


async def test_private_resolution_is_blocked(client, harness):
    harness.resolver.mapping.update(
        {
            "corp.example.com": ("10.0.0.5",),
            "tailnet.example.com": ("100.64.0.1",),
            "metadata.example.com": ("169.254.169.254",),
        }
    )
    for domain in harness.resolver.mapping:
        response = await client.post("/api/v1/scans", json={"domain": domain}, headers=AUTH)
        assert response.status_code == 403, domain
        assert response.json()["detail"]["error_code"] == "SSRF_BLOCKED", domain
    assert harness.scans == []


async def test_invalid_domain_is_rejected(client):
    response = await client.post("/api/v1/scans", json={"domain": "not_a_domain"}, headers=AUTH)
    assert response.status_code == 400
    assert response.json()["detail"]["error_code"] == "INVALID_DOMAIN"


async def test_dns_failure_is_reported_as_bad_gateway(client, harness):
    async def unresolvable(host: str) -> list[str]:
        raise OSError("resolver unavailable")

    harness.app.state.resolve_host = unresolvable
    response = await client.post("/api/v1/scans", json={"domain": "example.com"}, headers=AUTH)
    assert response.status_code == 502
    assert response.json()["detail"]["error_code"] == "DNS_RESOLUTION_FAILED"


async def test_disabled_tier_is_not_reachable(client, harness):
    response = await client.post(
        "/api/v1/scans", json={"domain": "example.com", "tier": "T1"}, headers=AUTH
    )
    assert response.status_code == 404
    assert response.json()["detail"]["error_code"] == "TIER_DISABLED"
    assert harness.scans == []


async def test_scan_round_trip_returns_a_complete_schema_valid_result(client, harness):
    response = await client.post("/api/v1/scans", json={"domain": "Example.COM."}, headers=AUTH)
    assert response.status_code == 202
    accepted = response.json()
    job_id = accepted["job_id"]
    assert accepted["status"] == "completed"
    assert accepted["domain"] == "example.com"
    assert accepted["tier"] == "T0"
    assert accepted["poll_url"] == f"/api/v1/scans/{job_id}"

    status_response = await client.get(accepted["poll_url"], headers=AUTH)
    assert status_response.status_code == 200
    body = status_response.json()
    assert body["status"] == "completed"
    assert body["error_code"] is None
    assert body["domain"] == "example.com"

    result = body["result"]
    assert result["job_id"] == job_id
    assert result["tier"] == "T0"
    assert result["tenant_id"] == "default"
    assert result["locale"] == "ja"
    assert len(result["checks"]) == 20
    assert len({check["id"] for check in result["checks"]}) == 20
    assert all(check["masked"] is False for check in result["checks"])
    assert result["summary"]["grade"] in set("ABCDF")

    rendered = result["rendered"]
    assert rendered["locale"] == "ja"
    assert 0 < len(rendered["items"]) <= 20
    # T0 is the free report: the technical spec and verification step stay hidden.
    assert all(item["technical_spec"] is None for item in rendered["items"])
    assert all(item["verification_step"] is None for item in rendered["items"])
    assert {email["role"] for email in rendered["emails"]} == {
        "dns_admin",
        "web_vendor",
        "internal_ops",
    }
    assert harness.scans == [(job_id, "example.com", "T0", "default", "ja")]

    localized = await client.get(accepted["poll_url"], params={"locale": "en"}, headers=AUTH)
    assert localized.status_code == 200
    english = localized.json()["result"]
    assert english["locale"] == "en"
    assert english["rendered"]["locale"] == "en"
    assert english["rendered"]["emails"][0]["subject"] != rendered["emails"][0]["subject"]


async def test_unknown_job_returns_404(client):
    response = await client.get(f"/api/v1/scans/{UNKNOWN_JOB}", headers=AUTH)
    assert response.status_code == 404
    assert response.json()["detail"]["error_code"] == "JOB_NOT_FOUND"


async def test_concurrent_requests_reuse_the_inflight_job(queued_client, queued_harness):
    first = await queued_client.post("/api/v1/scans", json={"domain": "example.com"}, headers=AUTH)
    second = await queued_client.post("/api/v1/scans", json={"domain": "example.com"}, headers=AUTH)
    assert first.status_code == second.status_code == 202
    assert first.json()["status"] == "queued"
    assert second.json() == first.json()
    assert len(queued_harness.scans) == 1


async def test_queue_failure_marks_the_job_failed(settings):
    store = InMemoryJobStore()

    async def unavailable(*args, **kwargs):
        raise RuntimeError("redis down")

    async def resolver(host: str) -> list[str]:
        return [PUBLIC_IP]

    app = create_app(settings, job_store=store, enqueue_scan=unavailable, resolve=resolver)
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://origin.test"
    ) as http:
        response = await http.post("/api/v1/scans", json={"domain": "example.com"}, headers=AUTH)
    assert response.status_code == 503
    assert response.json()["detail"]["error_code"] == "QUEUE_UNAVAILABLE"
