"""Scoring engine, caps, deterministic ordering and tier masking."""

from __future__ import annotations

import pytest

from app.schemas.scan import CheckResult
from app.scoring.engine import (
    CAP_RULES,
    build_summary,
    calculate_scan_summary,
    grade_for,
    points_for,
    triggered_caps,
)
from app.scoring.masker import MASKED_EVIDENCE, apply_tier_mask
from app.scoring.registry import (
    CATEGORY_MAX,
    CHECK_IDS,
    CHECK_REGISTRY,
    TOTAL_POINTS,
    Status,
)
from app.workers.mock_scanner import build_mock_result

JOB_ID = "12345678-1234-5678-1234-567812345678"
FIXED_TS = "2026-01-01T00:00:00Z"


def _result(tier: str = "T0", statuses: dict[str, Status] | None = None):
    return build_mock_result(
        job_id=JOB_ID,
        domain="example.com",
        tier=tier,
        scanned_at=FIXED_TS,
        statuses=statuses,
    )


def _checks(statuses: dict[str, Status]) -> list[CheckResult]:
    return [
        CheckResult(
            id=spec.id,
            category=spec.category,
            status=statuses.get(spec.id, "PASS"),
            points_earned=points_for(statuses.get(spec.id, "PASS"), spec.points_max),
            points_max=spec.points_max,
            assignee_role=spec.assignee_role,
            evidence={"domain": "example.com"},
        )
        for spec in CHECK_REGISTRY
    ]


# --- registry -------------------------------------------------------------
def test_registry_is_twenty_checks_one_hundred_points():
    assert len(CHECK_REGISTRY) == 20
    assert len(set(CHECK_IDS)) == 20
    assert TOTAL_POINTS == 100
    assert CATEGORY_MAX == {"mail": 40, "web": 35, "domain": 25}
    for category, maximum in CATEGORY_MAX.items():
        assert sum(spec.points_max for spec in CHECK_REGISTRY if spec.category == category) == maximum


def test_rule_keys_map_to_the_dictionary_namespace():
    keys = {spec.rule_key for spec in CHECK_REGISTRY}
    assert "MAIL-SPF_EXISTS" in keys
    assert "WEB-TLS_CERT_VALIDITY" in keys
    assert "DOM-RDAP_EXPIRY_LOCK" in keys
    assert all(key.split("-")[0] in {"MAIL", "WEB", "DOM", "CT"} for key in keys)


# --- points / grades ------------------------------------------------------
@pytest.mark.parametrize(
    ("status", "points_max", "expected"),
    [("PASS", 8, 8), ("WARN", 5, 2), ("WARN", 4, 2), ("FAIL", 8, 0), ("NA", 8, 0)],
)
def test_points_for(status: str, points_max: int, expected: int) -> None:
    assert points_for(status, points_max) == expected


@pytest.mark.parametrize(
    ("score", "grade"),
    [
        (100, "A"),
        (90, "A"),
        (89, "B"),
        (75, "B"),
        (74, "C"),
        (60, "C"),
        (59, "D"),
        (40, "D"),
        (39, "F"),
        (0, "F"),
    ],
)
def test_grade_thresholds(score: int, grade: str) -> None:
    assert grade_for(score) == grade


def test_all_pass_scores_one_hundred_without_caps():
    summary = build_summary(_checks({}))
    assert (summary.raw_score, summary.final_score, summary.grade) == (100, 100, "A")
    assert summary.applied_caps == []
    assert summary.top_critical_issues == []


def test_na_checks_are_excluded_from_the_denominator():
    summary = calculate_scan_summary(_checks({"MAIL_SPF_EXISTS": "NA", "DOM_RDAP_EXPIRY_LOCK": "NA"}))
    assert summary.raw_score == 100
    assert summary.category_scores.mail.earned == 34  # 40 - 6
    assert summary.category_scores.mail.max == 40  # static ceiling never shrinks
    assert summary.category_scores.domain.earned == 19  # 25 - 6


def test_warn_earns_half_points():
    summary = calculate_scan_summary(_checks({"MAIL_SPF_EXISTS": "WARN"}))
    assert summary.raw_score == (100 * 97) // 100
    assert summary.category_scores.mail.earned == 37


def test_tls_failure_caps_the_score_at_59():
    summary = build_summary(_checks({"WEB_TLS_CERT_VALIDITY": "FAIL"}))
    assert summary.raw_score == 94
    assert summary.final_score == 59
    assert summary.grade == "D"
    assert summary.applied_caps == ["CAP_WEB_TLS_CERT_VALIDITY_FAIL"]


def test_both_mail_failures_apply_the_69_cap():
    summary = calculate_scan_summary(
        _checks({"MAIL_SPF_EXISTS": "FAIL", "MAIL_DMARC_EXISTS": "FAIL"})
    )
    assert summary.raw_score == 88
    assert summary.applied_caps == ["CAP_MAIL_SPF_AND_DMARC_MISSING"]
    assert summary.final_score == 69
    assert summary.grade == "C"


def test_applied_caps_are_ordered_by_ceiling_then_id():
    summary = build_summary(
        _checks({"WEB_TLS_CERT_VALIDITY": "FAIL", "DOM_RDAP_EXPIRY_LOCK": "FAIL"})
    )
    assert summary.applied_caps == [
        "CAP_DOM_RDAP_EXPIRY_LOCK_FAIL",
        "CAP_WEB_TLS_CERT_VALIDITY_FAIL",
    ]
    assert {rule.ceiling for rule in CAP_RULES} == {59, 69}


def test_caps_need_every_trigger_to_fail():
    checks = _checks({"MAIL_SPF_EXISTS": "FAIL"})
    assert triggered_caps(checks) == []


def test_top_issues_are_fail_first_then_warn_by_weight_and_capped_at_three():
    summary = calculate_scan_summary(
        _checks(
            {
                "MAIL_MTA_STS_TLS": "FAIL",
                "WEB_HEADER_HSTS": "FAIL",
                "DOM_CAA_RECORD": "FAIL",
                "MAIL_DMARC_POLICY": "WARN",  # heaviest WARN, yet the 3 FAILs fill every slot
            }
        )
    )
    ids = [issue.check_id for issue in summary.top_critical_issues]
    assert len(ids) == 3
    assert ids == ["DOM_CAA_RECORD", "MAIL_MTA_STS_TLS", "WEB_HEADER_HSTS"]


def test_top_issues_fall_back_to_warn_checks():
    summary = calculate_scan_summary(
        _checks({"MAIL_DMARC_POLICY": "WARN", "WEB_INFO_LEAK_HEADERS": "WARN"})
    )
    assert [issue.check_id for issue in summary.top_critical_issues] == [
        "MAIL_DMARC_POLICY",
        "WEB_INFO_LEAK_HEADERS",
    ]


def test_build_summary_alias_matches_calculate_scan_summary():
    """Regression guard for the container ImportError: both names must import."""
    checks = _checks({"WEB_TLS_CERT_VALIDITY": "FAIL"})
    assert build_summary(checks) == calculate_scan_summary(checks)


# --- masking --------------------------------------------------------------
def test_t0_mask_redacts_evidence_and_keeps_the_stored_result_intact():
    result = _result(tier="T0")
    view = apply_tier_mask(result)
    assert all(check.masked for check in view.checks)
    assert all(check.evidence == MASKED_EVIDENCE for check in view.checks)
    assert len(view.summary.top_critical_issues) <= 3
    assert all(not check.masked for check in result.checks)  # purity
    assert "vendor_instruction" in result.checks[0].evidence


def test_paid_tiers_receive_the_full_evidence():
    view = apply_tier_mask(_result(tier="T1"))
    assert all(not check.masked for check in view.checks)
    assert "vendor_instruction" in view.checks[0].evidence
