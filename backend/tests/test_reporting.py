"""T1 report layer: deterministic sample fixture, unmasked promotion, endpoint."""

from __future__ import annotations

from app.reporting.report import SAMPLE_JOB_ID, SAMPLE_SCAN_ID, build_sample_report
from app.workers.worker import validate_scan_result

AUTH = {"X-Internal-Secret": "test-internal-secret"}
UNKNOWN_JOB = "11111111-1111-1111-1111-111111111111"


def test_sample_report_is_deterministic_and_unmasked():
    first = build_sample_report(locale="en")
    second = build_sample_report(locale="en")

    assert first.model_dump(mode="json") == second.model_dump(mode="json")
    assert first.job_id == SAMPLE_JOB_ID
    assert first.domain == "example.com"
    assert first.tier == "T1"
    assert all(check.masked is False for check in first.checks)
    assert all("public" in check.evidence for check in first.checks)
    assert first.rendered is not None
    assert first.rendered.tier == "T1"
    assert first.rendered.items
    assert all(item.technical_spec for item in first.rendered.items)
    assert all(item.verification_step for item in first.rendered.items)
    validate_scan_result(first.model_dump(mode="json"))


async def test_report_endpoint_serves_the_sample_and_rejects_unknown_ids(client):
    response = await client.get(f"/api/v1/reports/{SAMPLE_SCAN_ID}?locale=ja", headers=AUTH)
    assert response.status_code == 200
    body = response.json()
    assert body["tier"] == "T1"
    assert body["locale"] == "ja"
    assert body["rendered"]["tier"] == "T1"
    assert body["rendered"]["items"][0]["technical_spec"]

    missing = await client.get(f"/api/v1/reports/{UNKNOWN_JOB}", headers=AUTH)
    assert missing.status_code == 404
    assert missing.json()["detail"]["error_code"] == "REPORT_NOT_FOUND"

    unauthorized = await client.get(f"/api/v1/reports/{SAMPLE_SCAN_ID}")
    assert unauthorized.status_code == 401
