"""Deterministic scoring engine: points, caps and grades.

Rules (locked, see memory-bank/systemPatterns.md):

* ``PASS = points_max``, ``WARN = floor(points_max * 0.5)``, ``FAIL = 0``,
  ``NA = 0`` and excluded from the denominator.
* ``raw_score = floor(100 * Σearned / Σgradable_max)``, ``0`` when nothing is gradable.
* ``final_score = min(raw_score, strictest triggered cap ceiling)``.
* grades: A 90-100, B 75-89, C 60-74, D 40-59, F 0-39 (aligned with the caps:
  59 -> D, 69 -> C).
* ``top_critical_issues``: highest-weight ``FAIL`` checks first, ``WARN`` checks
  fill the remaining slots, max 3.

No wall clock, no randomness, no LLM: identical input => identical output.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from app.schemas.scan import (
    CategoryScoreDomain,
    CategoryScoreMail,
    CategoryScoreWeb,
    CategoryScores,
    CheckResult,
    CriticalIssue,
    ScanSummary,
)
from app.scoring.registry import CHECKS_BY_ID, Grade, Status

GRADE_THRESHOLDS: tuple[tuple[int, Grade], ...] = ((90, "A"), (75, "B"), (60, "C"), (40, "D"))
MAX_CRITICAL_ISSUES = 3


@dataclass(frozen=True, slots=True)
class CapRule:
    """A hard ceiling that fires when every ``trigger_ids`` check is ``FAIL``."""

    id: str
    ceiling: int
    trigger_ids: tuple[str, ...]


#: The three caps, ordered by ceiling then id (as ``applied_caps`` must be).
CAP_RULES: tuple[CapRule, ...] = (
    CapRule("CAP_WEB_TLS_CERT_VALIDITY_FAIL", 59, ("WEB_TLS_CERT_VALIDITY",)),
    CapRule("CAP_DOM_RDAP_EXPIRY_LOCK_FAIL", 59, ("DOM_RDAP_EXPIRY_LOCK",)),
    CapRule("CAP_MAIL_SPF_AND_DMARC_MISSING", 69, ("MAIL_SPF_EXISTS", "MAIL_DMARC_EXISTS")),
)


def points_for(status: Status | str, points_max: int) -> int:
    """Points earned by one check for ``status`` (WARN rounds down)."""
    if status == "PASS":
        return points_max
    if status == "WARN":
        return points_max // 2
    return 0


def grade_for(score: int) -> Grade:
    """Map a 0-100 score onto A-F."""
    for floor, grade in GRADE_THRESHOLDS:
        if score >= floor:
            return grade
    return "F"


def triggered_caps(checks: Sequence[CheckResult]) -> list[CapRule]:
    """Caps whose trigger fired, ordered by ceiling ascending then id."""
    by_id = {check.id: check for check in checks}
    fired = [
        rule
        for rule in CAP_RULES
        if all(
            (check := by_id.get(check_id)) is not None and check.status == "FAIL"
            for check_id in rule.trigger_ids
        )
    ]
    return sorted(fired, key=lambda rule: (rule.ceiling, rule.id))


def ranked_issues(checks: Sequence[CheckResult]) -> list[CheckResult]:
    """``FAIL`` checks first (weight desc, id asc), then ``WARN``; at most 3."""
    by_weight = lambda check: (-check.points_max, check.id)  # noqa: E731
    fails = sorted((check for check in checks if check.status == "FAIL"), key=by_weight)
    warns = sorted((check for check in checks if check.status == "WARN"), key=by_weight)
    return [*fails, *warns][:MAX_CRITICAL_ISSUES]


def calculate_scan_summary(checks: Sequence[CheckResult]) -> ScanSummary:
    """Assemble the summary of a complete 20-check result (pure function)."""
    gradable = [check for check in checks if check.status != "NA"]
    gradable_max = sum(check.points_max for check in gradable)
    earned = sum(check.points_earned for check in gradable)
    raw_score = 0 if gradable_max == 0 else (100 * earned) // gradable_max

    fired = triggered_caps(checks)
    final_score = min([raw_score, *(rule.ceiling for rule in fired)])

    category_scores = CategoryScores(
        mail=CategoryScoreMail(earned=sum(c.points_earned for c in checks if c.category == "mail")),
        web=CategoryScoreWeb(earned=sum(c.points_earned for c in checks if c.category == "web")),
        domain=CategoryScoreDomain(
            earned=sum(c.points_earned for c in checks if c.category == "domain")
        ),
    )

    return ScanSummary(
        raw_score=raw_score,
        final_score=final_score,
        grade=grade_for(final_score),
        applied_caps=[rule.id for rule in fired],
        category_scores=category_scores,
        top_critical_issues=[
            CriticalIssue(
                check_id=check.id,
                category=check.category,
                assignee_role=check.assignee_role,
                rule_key=CHECKS_BY_ID[check.id].rule_key,
            )
            for check in ranked_issues(checks)
        ],
    )


def build_summary(checks: Sequence[CheckResult]) -> ScanSummary:
    """Backward-compatible alias of :func:`calculate_scan_summary`.

    Kept because ARQ workers, cached documents and the Step 2 test suite still
    import the original name. It is a pure delegation — no second code path — so
    both names always yield the identical, deterministic summary.
    """
    return calculate_scan_summary(checks)
