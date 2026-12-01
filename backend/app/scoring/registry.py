"""Canonical check registry: 20 checks / 100 points.

Mail 7 checks / 40 pts, Web 8 / 35, CT & Domain 5 / 25. The weights are static:
a check that degrades to ``NA`` is dropped from the denominator, it never
shrinks a category ceiling. Every ``CheckSpec.id`` has exactly one plugin in
``app/checks/<category>/`` (Step 3); ``app/checks/__init__.py`` asserts the two
sets are identical at import time.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, Literal

Category = Literal["mail", "web", "domain"]
AssigneeRole = Literal["dns_admin", "web_vendor", "internal_ops"]
Status = Literal["PASS", "WARN", "FAIL", "NA"]
Grade = Literal["A", "B", "C", "D", "F"]

#: Bump on any breaking change (check id set, weights, summary fields).
#: 2.0.0 (Step 3): the 20 canonical passive check ids and weights replaced the
#: Step 2 placeholders — a breaking change for every cached document.
SCHEMA_VERSION: Final[str] = "2.0.0"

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
    CheckSpec("MAIL_SPF_EXISTS", "mail", 6, "dns_admin"),
    CheckSpec("MAIL_SPF_SYNTAX_POLICY", "mail", 6, "dns_admin"),
    CheckSpec("MAIL_DMARC_EXISTS", "mail", 6, "dns_admin"),
    CheckSpec("MAIL_DMARC_POLICY", "mail", 7, "dns_admin"),
    CheckSpec("MAIL_DKIM_CONFIG", "mail", 7, "dns_admin"),
    CheckSpec("MAIL_MX_HYGIENE", "mail", 4, "dns_admin"),
    CheckSpec("MAIL_MTA_STS_TLS", "mail", 4, "dns_admin"),
    # --- Web: 8 checks / 35 points ---------------------------------------
    CheckSpec("WEB_HTTPS_REDIRECT", "web", 5, "web_vendor"),
    CheckSpec("WEB_TLS_CERT_VALIDITY", "web", 6, "web_vendor"),
    CheckSpec("WEB_TLS_PROTOCOL", "web", 5, "web_vendor"),
    CheckSpec("WEB_HEADER_HSTS", "web", 4, "web_vendor"),
    CheckSpec("WEB_HEADER_CLICKJACK_MIME", "web", 4, "web_vendor"),
    CheckSpec("WEB_HEADER_CSP", "web", 4, "web_vendor"),
    CheckSpec("WEB_COOKIE_FLAGS", "web", 4, "web_vendor"),
    CheckSpec("WEB_INFO_LEAK_HEADERS", "web", 3, "web_vendor"),
    # --- CT & Domain: 5 checks / 25 points -------------------------------
    CheckSpec("DOM_CT_SUBDOMAIN_HYGIENE", "domain", 6, "web_vendor"),
    CheckSpec("DOM_RDAP_EXPIRY_LOCK", "domain", 6, "dns_admin"),
    CheckSpec("DOM_CAA_RECORD", "domain", 4, "dns_admin"),
    CheckSpec("DOM_DNSSEC_STATUS", "domain", 4, "dns_admin"),
    CheckSpec("DOM_PUBLIC_TRUST_FILES", "domain", 5, "internal_ops"),
)

CHECK_IDS: Final[tuple[str, ...]] = tuple(spec.id for spec in CHECK_REGISTRY)
CHECKS_BY_ID: Final[dict[str, CheckSpec]] = {spec.id: spec for spec in CHECK_REGISTRY}
TOTAL_POINTS: Final[int] = sum(spec.points_max for spec in CHECK_REGISTRY)
