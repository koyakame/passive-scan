"""Deterministic infrastructure badges for the T0 report header.

The snapshot is derived from the *already observed* facts (MX, NS/CNAME and the
certificate metadata) - no extra network call, no LLM, no clock read: the
reference date is the scan timestamp, so replaying the same document always
yields the same badges. Fields that could not be observed read "Not observed"
rather than being filled with a plausible-looking guess.
"""

from __future__ import annotations

from datetime import date, datetime
from typing import Final

from app.checks.observations import NOT_OBSERVED, DomainObservations
from app.schemas.scan import EdgeBadge, EnvironmentSnapshot, MailProviderBadge, TlsBadge

#: Evidence strings are a single public line; keep them inside the schema bound.
MAX_EVIDENCE_CHARS: Final[int] = 200


def _clamp(value: str) -> str:
    return value[:MAX_EVIDENCE_CHARS]


def reference_date(scanned_at: str) -> date:
    """Scan timestamp -> date; an unparsable value falls back to 1970-01-01."""
    try:
        return datetime.fromisoformat(scanned_at.replace("Z", "+00:00")).date()
    except ValueError:  # pragma: no cover - scanned_at is schema-constrained
        return date(1970, 1, 1)


def build_environment_snapshot(
    observations: DomainObservations, *, scanned_at: str
) -> EnvironmentSnapshot:
    """Assemble the three compact badges shown above the findings."""
    mx = ", ".join(observations.mx) or "no MX record observed"
    nameservers = ", ".join(observations.nameservers) or "no NS record observed"
    edge_evidence = f"NS {nameservers}"
    if observations.www_cname:
        edge_evidence += f"; www CNAME {observations.www_cname}"
    tls_evidence = observations.certificate_issuer or "the TLS handshake did not complete"
    if observations.tls_protocol:
        tls_evidence += f"; {observations.tls_protocol}"
    return EnvironmentSnapshot(
        mail_provider=MailProviderBadge(
            provider=observations.mail_provider,
            evidence=_clamp(f"MX {mx}"),
        ),
        edge=EdgeBadge(provider=observations.edge_provider, evidence=_clamp(edge_evidence)),
        tls=TlsBadge(
            issuer=observations.certificate_issuer or NOT_OBSERVED,
            evidence=_clamp(tls_evidence),
            not_after=observations.certificate_not_after or reference_date(scanned_at).isoformat(),
            days_remaining=observations.certificate_days_remaining or 0,
        ),
    )


__all__ = ["MAX_EVIDENCE_CHARS", "build_environment_snapshot", "reference_date"]
