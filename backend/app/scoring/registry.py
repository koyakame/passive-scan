"""Canonical check registry: 20 checks / 100 points.

Mail 7 checks / 40 pts, Web 8 / 35, CT & Domain 5 / 25. The weights are static:
a check that degrades to ``NA`` is dropped from the denominator, it never
shrinks a category ceiling. Step 3 adds one plugin per ``CheckSpec.id`` under
``app/checks/<category>/``; Step 4 replaces the mock scanner with them.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, Literal

Category = Literal["mail", "web", "domain"]
AssigneeRole = Literal["dns_admin", "web_vendor", "internal_ops"]
Status = Literal["PASS", "WARN", "FAIL", "NA"]
Grade = Literal["A", "B", "C", "D", "F"]

#: Bump on any breaking change (check id set, weights, summary fields).
SCHEMA_VERSION: Final[str] = "1.0.0"

#: Static category allocation — never shrinks when checks return NA.
CATEGORY_MAX: Final[dict[str, int]] = {"mail": 40, "web": 35, "domain": 25}


@dataclass(frozen=True, slots=True)
class CheckSpec:
    """One registry row: identity, weight and remediation owner."""

    id: str
    category: Category
    points_max: int
    assignee_role: AssigneeRole

    @property
    def rule_key(self) -> str:
        """``MAIL_SPF_EXISTS`` -> ``MAIL-SPF_EXISTS`` (rule dictionary key)."""
        prefix, _, suffix = self.id.partition("_")
        return f"{prefix}-{suffix}"


#: 20 checks / 100 points. Order is the canonical presentation order.
CHECK_REGISTRY: Final[tuple[CheckSpec, ...]] = (
    # --- Mail: 7 checks / 40 points -------------------------------------
    CheckSpec("MAIL_SPF_EXISTS", "mail", 8, "dns_admin"),
    CheckSpec("MAIL_SPF_STRICT", "mail", 5, "dns_admin"),
    CheckSpec("MAIL_DMARC_EXISTS", "mail", 8, "dns_admin"),
    CheckSpec("MAIL_DMARC_POLICY", "mail", 6, "dns_admin"),
    CheckSpec("MAIL_DKIM_SELECTOR", "mail", 5, "dns_admin"),
    CheckSpec("MAIL_MX_HEALTH", "mail", 5, "dns_admin"),
    CheckSpec("MAIL_MTA_STS", "mail", 3, "dns_admin"),
    # --- Web: 8 checks / 35 points ---------------------------------------
    CheckSpec("WEB_TLS_CERT_VALIDITY", "web", 6, "web_vendor"),
    CheckSpec("WEB_TLS_PROTOCOL_VERSION", "web", 5, "web_vendor"),
    CheckSpec("WEB_HSTS_ENABLED", "web", 4, "web_vendor"),
    CheckSpec("WEB_CSP_PRESENT", "web", 4, "web_vendor"),
    CheckSpec("WEB_SECURITY_HEADERS", "web", 4, "web_vendor"),
    CheckSpec("WEB_HTTPS_REDIRECT", "web", 4, "web_vendor"),
    CheckSpec("WEB_SERVER_HEADER_DISCLOSURE", "web", 4, "web_vendor"),
    CheckSpec("WEB_COOKIE_FLAGS", "web", 4, "web_vendor"),
    # --- CT & Domain: 5 checks / 25 points -------------------------------
    CheckSpec("DOM_RDAP_EXPIRY_LOCK", "domain", 8, "dns_admin"),
    CheckSpec("DOM_DNSSEC", "domain", 6, "dns_admin"),
    CheckSpec("DOM_CAA_POLICY", "domain", 4, "dns_admin"),
    CheckSpec("DOM_NS_REDUNDANCY", "domain", 4, "dns_admin"),
    CheckSpec("CT_SHADOW_ISSUANCE", "domain", 3, "internal_ops"),
)

CHECK_IDS: Final[tuple[str, ...]] = tuple(spec.id for spec in CHECK_REGISTRY)
CHECKS_BY_ID: Final[dict[str, CheckSpec]] = {spec.id: spec for spec in CHECK_REGISTRY}
TOTAL_POINTS: Final[int] = sum(spec.points_max for spec in CHECK_REGISTRY)
