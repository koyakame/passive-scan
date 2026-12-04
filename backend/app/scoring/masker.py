"""Tier masking — a pure presentation function over a :class:`ScanResult`.

The origin always computes and stores the complete result (``masked: false``,
evidence included); masking never mutates the stored document and never
triggers a rescan, so a T1 upgrade is an entitlement change only.

| field                | T0                        | T1 / T2 / T3 |
|----------------------|---------------------------|--------------|
| ``evidence``         | ``{"redacted": true}``    | full         |
| ``public_evidence``  | preserved (T0-safe)       | preserved    |
| ``masked``           | ``true``                  | ``false``    |
| ``summary``          | preserved                 | preserved    |
| ``top_critical_issues`` | capped at 3 (schema max) | same       |
"""

from __future__ import annotations

from typing import Any

from app.schemas.scan import ScanResult

#: Placeholder stored in place of the detailed evidence for T0 viewers.
MASKED_EVIDENCE: dict[str, Any] = {"redacted": True}

#: Tiers whose checks are redacted. T1+ receive the evidence verbatim.
MASKED_TIERS = frozenset({"T0"})

#: The shared schema allows at most three critical issues in the summary.
MAX_CRITICAL_ISSUES = 3


def apply_tier_mask(result: ScanResult) -> ScanResult:
    """Return a masked copy for T0, or an unmasked copy for T1-T3."""
    if result.tier in MASKED_TIERS:
        checks = [
            check.model_copy(update={"evidence": dict(MASKED_EVIDENCE), "masked": True})
            for check in result.checks
        ]
        summary = result.summary.model_copy(
            update={
                "top_critical_issues": list(result.summary.top_critical_issues)[
                    :MAX_CRITICAL_ISSUES
                ]
            }
        )
        return result.model_copy(update={"checks": checks, "summary": summary})

    checks = [check.model_copy(update={"masked": False}) for check in result.checks]
    return result.model_copy(update={"checks": checks})
