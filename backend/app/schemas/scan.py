"""API + domain models (Pydantic v2).

``ScanResult`` is a faithful mirror of ``shared/schemas/scan_result.schema.json``
(required fields, enums, patterns, 20 checks, 3 critical issues, caps); the test
suite validates the serialized document against the JSON Schema itself, so the
two contracts cannot drift apart silently.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.scoring.registry import CHECK_IDS, SCHEMA_VERSION, Grade, Status

#: Exactly the 20 registered check ids (single source: app/scoring/registry.py).
CheckId = Literal[*CHECK_IDS]
Category = Literal["mail", "web", "domain"]
AssigneeRole = Literal["dns_admin", "web_vendor", "internal_ops"]
Tier = Literal["T0", "T1", "T2", "T3"]
#: Presentation locales supported by the trilingual rule dictionary.
Locale = Literal["ja", "en", "zh-HK"]
CapId = Literal[
    "CAP_WEB_TLS_CERT_VALIDITY_FAIL",
    "CAP_DOM_RDAP_EXPIRY_LOCK_FAIL",
    "CAP_MAIL_SPF_AND_DMARC_MISSING",
]
JobStatus = Literal["queued", "in_progress", "completed", "failed"]

#: Hostname shape of the shared contract. The ``{1,253}`` lookahead of the JSON
#: Schema is expressed as ``max_length=253`` below: pydantic-core uses the Rust
#: regex engine, which has no look-around support.
DOMAIN_PATTERN = r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
TENANT_PATTERN = r"^[a-z0-9][a-z0-9_-]{0,63}$"
RULE_KEY_PATTERN = r"^(MAIL|WEB|DOM|CT)-[A-Z0-9_]+$"
UUID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"

CHECK_COUNT = len(CHECK_IDS)
MAX_CRITICAL_ISSUES = 3
#: Passed checks surfaced next to the action items in the free report.
MAX_PASSED_HIGHLIGHTS = 3
#: One remediation owner per role in the vendor email wrapper.
MAX_ROLES = 3
#: Short public observation: label key + concrete observed value.
OBSERVATION_LABEL_PATTERN = r"^[a-z0-9_]+$"


class _StrictModel(BaseModel):
    """Reject unknown keys, mirroring ``additionalProperties: false``."""

    model_config = ConfigDict(extra="forbid")


class CheckResult(_StrictModel):
    id: CheckId
    category: Category
    status: Status
    points_earned: int = Field(ge=0, le=10)
    points_max: int = Field(ge=1, le=10)
    assignee_role: AssigneeRole
    evidence: dict[str, Any]
    masked: bool = False
    duration_ms: int = Field(default=0, ge=0)
    error: str | None = Field(default=None, max_length=500)

    @model_validator(mode="after")
    def _fail_scores_zero(self) -> "CheckResult":
        if self.status == "FAIL" and self.points_earned != 0:
            raise ValueError("status=FAIL requires points_earned=0")
        return self


class _CategoryScore(_StrictModel):
    earned: int = Field(ge=0)
    max: int = Field(ge=0)


class CategoryScoreMail(_CategoryScore):
    earned: int = Field(ge=0, le=40)
    max: Literal[40] = 40


class CategoryScoreWeb(_CategoryScore):
    earned: int = Field(ge=0, le=35)
    max: Literal[35] = 35


class CategoryScoreDomain(_CategoryScore):
    earned: int = Field(ge=0, le=25)
    max: Literal[25] = 25


class CategoryScores(_StrictModel):
    mail: CategoryScoreMail
    web: CategoryScoreWeb
    domain: CategoryScoreDomain


class CriticalIssue(_StrictModel):
    check_id: CheckId
    category: Category
    assignee_role: AssigneeRole
    rule_key: str = Field(pattern=RULE_KEY_PATTERN)


class EvidenceObservation(_StrictModel):
    """One concrete public observation: a localized-able label key + raw value."""

    label: str = Field(pattern=OBSERVATION_LABEL_PATTERN, max_length=40)
    value: str = Field(min_length=1, max_length=200)


class PublicEvidence(_StrictModel):
    """T0-safe observations for one check (raw tokens are always redacted)."""

    check_id: CheckId
    category: Category
    observations: list[EvidenceObservation] = Field(default_factory=list, max_length=4)


class PassedHighlight(_StrictModel):
    """A check the target already passes, with its concrete observed value."""

    check_id: CheckId
    category: Category
    rule_key: str = Field(pattern=RULE_KEY_PATTERN)
    evidence: str = Field(default="", max_length=200)


class MailProviderBadge(_StrictModel):
    """Mail provider inferred from the MX records."""

    provider: str = Field(min_length=1, max_length=80)
    evidence: str = Field(default="", max_length=200)


class EdgeBadge(_StrictModel):
    """DNS / CDN edge inferred from the NS and CNAME records."""

    provider: str = Field(min_length=1, max_length=80)
    evidence: str = Field(default="", max_length=200)


class TlsBadge(_StrictModel):
    """Certificate profile: issuer plus the validity window."""

    issuer: str = Field(min_length=1, max_length=80)
    evidence: str = Field(default="", max_length=200)
    not_after: str = Field(pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
    days_remaining: int = Field(ge=0, le=3650)


class EnvironmentSnapshot(_StrictModel):
    """Deterministic infrastructure badges shown above the T0 findings."""

    mail_provider: MailProviderBadge
    edge: EdgeBadge
    tls: TlsBadge


class ScanSummary(_StrictModel):
    raw_score: int = Field(ge=0, le=100)
    final_score: int = Field(ge=0, le=100)
    grade: Grade
    applied_caps: list[CapId] = Field(default_factory=list)
    category_scores: CategoryScores
    top_critical_issues: list[CriticalIssue] = Field(default_factory=list, max_length=MAX_CRITICAL_ISSUES)
    passed_highlights: list[PassedHighlight] = Field(
        default_factory=list, max_length=MAX_PASSED_HIGHLIGHTS
    )

    @model_validator(mode="after")
    def _cap_never_raises_the_score(self) -> "ScanSummary":
        if self.final_score > self.raw_score:
            raise ValueError("final_score must not exceed raw_score")
        return self


class RenderedItem(_StrictModel):
    """One localized remediation item: a FAIL/WARN check joined with its rule."""

    check_id: CheckId
    rule_key: str = Field(pattern=RULE_KEY_PATTERN)
    status: Literal["FAIL", "WARN"]
    status_label: str = Field(max_length=120)
    title: str = Field(max_length=280)
    description: str = Field(max_length=280)
    business_impact: Literal["fail", "warn"]
    impact_explanation: str = Field(max_length=280)
    action_summary: str = Field(max_length=400)
    subject_tag: str = Field(max_length=120)
    #: Hidden at T0 (free report); populated for T1-T3.
    technical_spec: str | None = Field(default=None, max_length=4000)
    #: Hidden at T0 (free report); populated for T1-T3.
    verification_step: str | None = Field(default=None, max_length=600)
    effort_minutes: int = Field(ge=1, le=480)
    assignee_role: AssigneeRole
    role_label: str = Field(max_length=120)


class RenderedEmail(_StrictModel):
    """Vendor email addressed to one remediation owner."""

    role: AssigneeRole
    role_label: str = Field(max_length=120)
    subject: str = Field(max_length=200)
    body: str = Field(max_length=20000)
    item_count: int = Field(ge=1, le=CHECK_COUNT)
    total_effort_minutes: int = Field(ge=0, le=480 * CHECK_COUNT)


class RenderedReport(_StrictModel):
    """Localized remediation packet, regenerable for any locale at read time."""

    locale: Locale
    tier: Tier
    items: list[RenderedItem] = Field(default_factory=list, max_length=CHECK_COUNT)
    emails: list[RenderedEmail] = Field(default_factory=list, max_length=MAX_ROLES)
    total_effort_minutes: int = Field(default=0, ge=0, le=480 * CHECK_COUNT)
    applied_caps: list[CapId] = Field(default_factory=list)
    cap_explanations: list[str] = Field(default_factory=list, max_length=3)


class ScanResult(_StrictModel):
    """Complete, tier-agnostic scan document (masking happens at presentation)."""

    schema_version: str = Field(default=SCHEMA_VERSION, pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")
    job_id: str = Field(pattern=UUID_PATTERN)
    domain: str = Field(min_length=1, max_length=253, pattern=DOMAIN_PATTERN)
    tier: Tier
    tenant_id: str = Field(default="default", pattern=TENANT_PATTERN)
    locale: Locale = "ja"
    scanned_at: str = Field(pattern=r"Z$")  # ISO 8601 UTC
    cached: bool = False
    #: Filled by the worker; re-rendered on demand by ``GET /api/v1/scans/{job_id}?locale=``.
    rendered: RenderedReport | None = None
    #: Deterministic infrastructure badges for the T0 report header.
    environment: EnvironmentSnapshot
    #: T0-safe observations per check; never contains a raw verification token.
    public_evidence: list[PublicEvidence] = Field(default_factory=list, max_length=CHECK_COUNT)
    summary: ScanSummary
    checks: list[CheckResult] = Field(min_length=CHECK_COUNT, max_length=CHECK_COUNT)

    @model_validator(mode="after")
    def _checks_are_unique(self) -> "ScanResult":
        ids = [check.id for check in self.checks]
        if len(set(ids)) != len(ids):
            raise ValueError("checks must not contain duplicate ids")
        if len({item.check_id for item in self.public_evidence}) != len(self.public_evidence):
            raise ValueError("public_evidence must not contain duplicate check ids")
        return self


class ScanRequest(_StrictModel):
    """Body of ``POST /api/v1/scans``."""

    domain: str = Field(min_length=1, max_length=2048)
    tier: Tier = "T0"
    tenant_id: str = Field(default="default", pattern=TENANT_PATTERN)
    locale: Locale = "ja"


class ScanJobAccepted(_StrictModel):
    """``202`` body returned when a job is queued."""

    job_id: str = Field(pattern=UUID_PATTERN)
    status: JobStatus = "queued"
    domain: str
    tier: Tier
    poll_url: str


class ScanJobStatusResponse(_StrictModel):
    """``GET /api/v1/scans/{job_id}`` body."""

    job_id: str
    status: JobStatus
    domain: str | None = None
    tier: Tier | None = None
    result: ScanResult | None = None
    error_code: str | None = None


__all__ = [
    "AssigneeRole",
    "CapId",
    "Category",
    "CategoryScores",
    "CheckId",
    "CheckResult",
    "CriticalIssue",
    "EdgeBadge",
    "EnvironmentSnapshot",
    "EvidenceObservation",
    "JobStatus",
    "Locale",
    "MailProviderBadge",
    "PassedHighlight",
    "PublicEvidence",
    "RenderedEmail",
    "RenderedItem",
    "RenderedReport",
    "ScanJobAccepted",
    "ScanJobStatusResponse",
    "ScanRequest",
    "ScanResult",
    "ScanSummary",
    "Tier",
    "TlsBadge",
]
