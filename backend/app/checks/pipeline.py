"""Observation -> 20-check document: deterministic evaluation, no network.

``build_result`` is the single assembler: the live worker and the offline
fixture path both call it, so a fixture document can never drift from a
production document in shape. Every decision is a pure function of the
observations - no clock, no randomness, no model.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Final, Mapping, Sequence

from app.checks.observations import (
    DomainObservations,
    trust_file_detail,
    trust_file_status,
)
from app.schemas.scan import CheckResult, Locale, PublicEvidence, ScanResult
from app.scoring.engine import calculate_scan_summary, points_for
from app.scoring.registry import CHECK_REGISTRY, SCHEMA_VERSION, Status
from app.scoring.snapshot import build_environment_snapshot

#: Longest observation value kept in one evidence row (schema bound is 200).
MAX_VALUE_CHARS: Final[int] = 200


def utc_timestamp() -> str:
    """ISO 8601 UTC with a ``Z`` suffix (the shared schema requires it)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _header_status(observed: bool, present: bool, missing: Status) -> Status:
    """NA when the HTTP probe failed, otherwise PASS / the given miss status."""
    if not observed:
        return "NA"
    return "PASS" if present else missing


def derive_statuses(o: DomainObservations) -> dict[str, Status]:
    """Status per check id, decided only by the observed public facts."""
    if o.source == "unavailable":
        return {spec.id: "NA" for spec in CHECK_REGISTRY}

    spf = (o.spf_record or "").lower()
    present = set(o.headers_present)
    observed = o.headers_observed
    return {
        "MAIL_SPF_EXISTS": "PASS" if spf else "FAIL",
        "MAIL_SPF_SYNTAX_POLICY": (
            "NA" if not spf else "PASS" if spf.endswith("-all") else "WARN" if spf.endswith("~all") else "FAIL"
        ),
        "MAIL_DMARC_EXISTS": "PASS" if o.dmarc_record else "FAIL",
        "MAIL_DMARC_POLICY": {
            "reject": "PASS",
            "quarantine": "WARN",
            "none": "FAIL",
        }.get(o.dmarc_policy or "", "NA"),
        "MAIL_DKIM_CONFIG": "NA" if o.dkim is None else "PASS" if o.dkim.strong else "WARN",
        "MAIL_MX_HYGIENE": (
            "PASS"
            if o.mail_provider.startswith("Null MX")
            else "WARN"
            if len(o.mx) == 1
            else "PASS"
        ),
        "MAIL_MTA_STS_TLS": "PASS" if o.mta_sts else "WARN",
        "WEB_HTTPS_REDIRECT": (
            "NA"
            if not o.redirect_chain
            else "PASS"
            if any("301" in hop or "308" in hop for hop in o.redirect_chain)
            else "WARN"
        ),
        "WEB_TLS_CERT_VALIDITY": (
            "NA"
            if o.certificate_days_remaining is None
            else "FAIL"
            if o.certificate_days_remaining <= 0
            else "WARN"
            if o.certificate_days_remaining < 15
            else "PASS"
        ),
        "WEB_TLS_PROTOCOL": (
            "NA"
            if o.tls_protocol is None
            else "WARN"
            if o.tls_protocol in ("TLSv1", "TLSv1.1")
            else "PASS"
        ),
        "WEB_HEADER_HSTS": _header_status(
            observed, "Strict-Transport-Security" in present, "FAIL"
        ),
        "WEB_HEADER_CLICKJACK_MIME": _header_status(
            observed,
            {"X-Frame-Options", "X-Content-Type-Options"} <= present,
            "FAIL",
        ),
        "WEB_HEADER_CSP": _header_status(observed, "Content-Security-Policy" in present, "WARN"),
        "WEB_COOKIE_FLAGS": (
            "NA"
            if o.cookies_missing_flags is None
            else "WARN"
            if o.cookies_missing_flags
            else "PASS"
        ),
        "WEB_INFO_LEAK_HEADERS": (
            "NA"
            if o.server_header is None
            else "WARN"
            if any(character.isdigit() for character in o.server_header)
            else "PASS"
        ),
        "DOM_CT_SUBDOMAIN_HYGIENE": (
            "NA" if o.ct is None else "WARN" if o.ct.sprawl else "PASS"
        ),
        "DOM_RDAP_EXPIRY_LOCK": (
            "NA"
            if o.rdap is None or o.rdap.days_remaining is None
            else "PASS"
            if o.rdap.compliant
            else "FAIL"
        ),
        "DOM_CAA_RECORD": "PASS" if o.caa_records else "WARN",
        "DOM_DNSSEC_STATUS": "NA" if o.dnssec is None else "PASS" if o.dnssec else "WARN",
        "DOM_PUBLIC_TRUST_FILES": trust_file_status(o.verification_records),
    }


def _obs(label: str, value: str) -> dict[str, str]:
    """One public observation row (``label`` is the localizable key)."""
    return {"label": label, "value": value[:MAX_VALUE_CHARS]}


PROBE_FAILED: Final[str] = "the site root did not answer over HTTPS; headers were not observed"


def _header_rows(o: DomainObservations, names: Sequence[str]) -> list[dict[str, str]]:
    """State explicitly which headers are present and which are missing."""
    if not o.headers_observed:
        return [_obs("probe", PROBE_FAILED)]
    return [
        _obs("header_present" if name in o.headers_present else "header_missing", name)
        for name in names
    ]


def public_observations(check_id: str, o: DomainObservations) -> list[dict[str, str]]:
    """Concrete public observations behind one check (tokens always redacted)."""
    if check_id in ("MAIL_SPF_EXISTS", "MAIL_SPF_SYNTAX_POLICY"):
        return [_obs("spf_record", o.spf_record or "no v=spf1 TXT record")]
    if check_id in ("MAIL_DMARC_EXISTS", "MAIL_DMARC_POLICY"):
        return [_obs("dmarc_record", o.dmarc_record or f"no TXT record at _dmarc.{o.domain}")]
    if check_id == "MAIL_DKIM_CONFIG":
        profile = o.dkim
        if profile is None:
            return [_obs("dns_record", "no published DKIM selector was observed")]
        name = f"{profile.selector}._domainkey.{o.domain}"
        if not profile.valid:
            return [_obs("dns_record", f"{name} TXT present without a usable v=DKIM1 key")]
        rows = [
            _obs(
                "dns_record",
                f"{name} TXT v=DKIM1; k={profile.key_type or 'rsa'}; p=<redacted>",
            )
        ]
        if profile.delegated_to:
            rows.append(_obs("dkim_delegation", f"{name} CNAME {profile.delegated_to}"))
        return rows
    if check_id == "MAIL_MX_HYGIENE":
        return [_obs("mx_record", ", ".join(o.mx) or "no MX record (the domain accepts no mail)")]
    if check_id == "MAIL_MTA_STS_TLS":
        return [_obs("dns_record", o.mta_sts or f"no TXT record at _mta-sts.{o.domain}")]
    if check_id == "WEB_HTTPS_REDIRECT":
        return [_obs("redirect", " -> ".join(o.redirect_chain) or "the HTTP root was unreachable")]
    if check_id == "WEB_TLS_CERT_VALIDITY":
        if o.certificate_not_after is None:
            return [_obs("certificate", "no certificate could be read")]
        return [
            _obs(
                "certificate",
                f"{o.certificate_issuer or 'unknown issuer'}, valid until {o.certificate_not_after}",
            )
        ]
    if check_id == "WEB_TLS_PROTOCOL":
        return [_obs("tls_protocol", o.tls_protocol or "the TLS handshake failed")]
    if check_id == "WEB_HEADER_HSTS":
        return _header_rows(o, ("Strict-Transport-Security",))
    if check_id == "WEB_HEADER_CLICKJACK_MIME":
        return _header_rows(o, ("X-Frame-Options", "X-Content-Type-Options"))
    if check_id == "WEB_HEADER_CSP":
        return _header_rows(o, ("Content-Security-Policy",))
    if check_id == "WEB_COOKIE_FLAGS":
        if o.cookies_missing_flags is None:
            return [_obs("cookie", "no Set-Cookie header on the site root")]
        return [
            _obs(
                "cookie",
                "missing flags: " + ", ".join(o.cookies_missing_flags)
                if o.cookies_missing_flags
                else "Secure, HttpOnly and SameSite are all set",
            )
        ]
    if check_id == "WEB_INFO_LEAK_HEADERS":
        if not o.headers_observed:
            return [_obs("probe", PROBE_FAILED)]
        if o.server_header is None:
            return [_obs("header_missing", "Server")]
        return [_obs("header_present", f"Server: {o.server_header}")]
    if check_id == "DOM_CT_SUBDOMAIN_HYGIENE":
        profile = o.ct
        if profile is None:
            return [_obs("ct_log", "certificate-transparency coverage was not measured")]
        counts = (
            f"{profile.unique_names} unique names; "
            f"{profile.recent_90d} issued in 90 days; {profile.recent_365d} in 365 days"
        )
        wildcard = (
            "wildcard names observed: " + ", ".join(profile.wildcard_names[:3])
            if profile.wildcard_names
            else "no wildcard names observed"
        )
        return [_obs("ct_log", counts), _obs("ct_names", wildcard)]
    if check_id == "DOM_RDAP_EXPIRY_LOCK":
        profile = o.rdap
        if profile is None:
            return [_obs("rdap", "registry data (RDAP) was not queried")]
        if profile.days_remaining is None or profile.expiry is None:
            return [_obs("rdap", f"no expiration event in the RDAP answer for {o.domain}")]
        parts = [
            f"expires {profile.expiry} ({profile.days_remaining} days)",
            f"transfer lock {'set' if profile.transfer_locked else 'not set'}",
        ]
        if profile.registrar:
            parts.append(f"registrar {profile.registrar}")
        if profile.statuses:
            parts.append("status " + ", ".join(profile.statuses))
        return [_obs("rdap", "; ".join(parts))]
    if check_id == "DOM_CAA_RECORD":
        return [_obs("caa_record", "; ".join(o.caa_records) or f"no CAA record at {o.domain}")]
    if check_id == "DOM_DNSSEC_STATUS":
        value = (
            "DNSSEC status could not be resolved"
            if o.dnssec is None
            else f"DS record {'present' if o.dnssec else 'absent'} for {o.domain}"
        )
        return [_obs("dnssec_status", value)]
    if check_id == "DOM_PUBLIC_TRUST_FILES":
        rows = [
            _obs("verification_record", f"{record.redacted_record} ({record.label})")
            for record in o.verification_records[:2]
        ]
        if not rows:
            return [_obs("verification_record", "no ownership-verification TXT record")]
        return [*rows, _obs("trust_file", trust_file_detail(o.verification_records))]
    return []


def evidence_for(
    check_id: str,
    status: Status,
    observations: DomainObservations,
    rows: Sequence[dict[str, str]],
) -> dict[str, Any]:
    """Full evidence (T1+); ``public`` is the T0-safe projection of ``rows``."""
    return {
        "domain": observations.domain,
        "source": observations.source,
        "observed": {
            "status": status.lower(),
            "detail": rows[0]["value"] if rows else "",
        },
        "public": list(rows),
        "vendor_instruction": {
            "action_summary": (
                f"Remediation guidance for {check_id} is rendered from the rule dictionary."
            ),
            "technical_spec": f"# {check_id} on {observations.domain}",
        },
    }


def build_checks(
    observations: DomainObservations,
    statuses: Mapping[str, Status] | None = None,
) -> list[CheckResult]:
    """One :class:`CheckResult` per registry entry, in canonical order."""
    table: Mapping[str, Status] = statuses if statuses is not None else derive_statuses(observations)
    checks: list[CheckResult] = []
    for spec in CHECK_REGISTRY:
        status: Status = table.get(spec.id, "NA")
        rows = public_observations(spec.id, observations)
        checks.append(
            CheckResult(
                id=spec.id,
                category=spec.category,
                status=status,
                points_earned=points_for(status, spec.points_max),
                points_max=spec.points_max,
                assignee_role=spec.assignee_role,
                evidence=evidence_for(spec.id, status, observations, rows),
                masked=False,
                duration_ms=0,
                error=None,
            )
        )
    return checks


def build_result(
    *,
    job_id: str,
    domain: str,
    observations: DomainObservations,
    tier: str = "T0",
    tenant_id: str = "default",
    locale: Locale = "ja",
    cached: bool = False,
    scanned_at: str | None = None,
    statuses: Mapping[str, Status] | None = None,
) -> ScanResult:
    """Assemble a complete, schema-conformant :class:`ScanResult`."""
    timestamp = scanned_at or utc_timestamp()
    checks = build_checks(observations, statuses)
    return ScanResult(
        schema_version=SCHEMA_VERSION,
        job_id=job_id,
        domain=domain,
        tier=tier,  # type: ignore[arg-type]
        tenant_id=tenant_id,
        locale=locale,
        scanned_at=timestamp,
        cached=cached,
        environment=build_environment_snapshot(observations, scanned_at=timestamp),
        public_evidence=[
            PublicEvidence(
                check_id=spec.id,
                category=spec.category,
                observations=public_observations(spec.id, observations),
            )
            for spec in CHECK_REGISTRY
        ],
        summary=calculate_scan_summary(checks),
        checks=checks,
    )


__all__ = [
    "MAX_VALUE_CHARS",
    "PROBE_FAILED",
    "build_checks",
    "build_result",
    "derive_statuses",
    "evidence_for",
    "public_observations",
    "utc_timestamp",
]
