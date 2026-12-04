"""Real, lightweight passive observations of one domain (DNS + HTTP/TLS).

Everything here is *passive*: public DNS records, a plain HTTPS GET of the site
root and a few well-known files. There is no port scan, no brute force, no
payload and no authentication, and every outbound call is bounded by a short
timeout so a slow target can never hold a scan open.

Two sources are supported:

* :func:`collect_observations` - the production path. DNS via dnspython, HTTP
  headers via httpx, certificate metadata via a TLS handshake. Every probe
  degrades independently: a timeout leaves that field ``None`` and the matching
  check becomes ``NA`` instead of failing the whole scan. A total failure yields
  ``source="unavailable"`` and the badges read "Not observed".
* :func:`fixture_observations` - a fixed, offline profile for the unit-test
  suite and ``USE_MOCK_SCANNER``. It is constant and never presented as a live
  probe (``source="fixture"``).

No value is ever derived from a hash of the domain name: a field is either
observed on the wire or absent.
"""

from __future__ import annotations

import asyncio
import re
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Final, Iterable, Sequence

import httpx

from app.checks.ct_log import CtProfile, ct_profile
from app.checks.dkim import DkimProfile, dkim_profile
from app.checks.rdap import RdapProfile, rdap_profile
from app.core.ssrf import validate_target
from app.net.dns_client import AsyncDnsClient
from app.net.http_client import HTTP_TIMEOUT_SECONDS, MAX_REDIRECTS, USER_AGENT
from app.scoring.registry import Status

#: Canonical domain used by the offline fixtures.
EXAMPLE_DOMAIN: Final[str] = "example.com"

#: Hard bounds: a scan must finish in seconds even when the target is dead.
DNS_TIMEOUT_SECONDS: Final[float] = 4.0

#: Response headers evaluated by the WEB_* checks.
SECURITY_HEADERS: Final[tuple[str, ...]] = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)

#: Well-known public files probed with a single GET each.
WELL_KNOWN_PATHS: Final[tuple[str, ...]] = (
    "/robots.txt",
    "/.well-known/security.txt",
    "/llms.txt",
)

NOT_OBSERVED: Final[str] = "Not observed"

#: ``(TXT prefix, vendor key, display label, deprecated)`` ownership records.
VENDOR_PATTERNS: Final[tuple[tuple[str, str, str, bool], ...]] = (
    ("google-site-verification", "google", "Google Search Console", False),
    ("MS=", "microsoft", "Microsoft 365", False),
    ("msvalidate.01", "bing", "Bing Webmaster Tools", False),
    ("yandex-verification", "yandex", "Yandex Webmaster (legacy)", True),
    ("baidu-site-verification", "baidu", "Baidu Webmaster (legacy)", True),
    ("pay-domain-verify", "legacy-payment", "Former payment provider (legacy)", True),
    ("atlassian-domain-verification", "atlassian", "Atlassian (legacy)", True),
    ("adobe-idp-site-verification", "adobe", "Adobe (legacy)", True),
)

#: MX suffix -> mail provider label.
MAIL_PROVIDER_SUFFIXES: Final[tuple[tuple[str, str], ...]] = (
    ("google.com", "Google Workspace"),
    ("googlemail.com", "Google Workspace"),
    ("protection.outlook.com", "Microsoft 365"),
    ("outlook.com", "Microsoft 365"),
    ("amazonaws.com", "Amazon SES / WorkMail"),
    ("zoho.com", "Zoho Mail"),
    ("pphosted.com", "Proofpoint Essentials"),
    ("mimecast.com", "Mimecast"),
    ("yandex.net", "Yandex Mail"),
    ("qq.com", "Tencent Exmail"),
)

#: NS/CNAME suffix -> DNS / CDN edge label.
EDGE_PROVIDER_SUFFIXES: Final[tuple[tuple[str, str], ...]] = (
    ("ns.cloudflare.com", "Cloudflare"),
    ("cloudflare.com", "Cloudflare"),
    ("cloudflare.net", "Cloudflare"),
    ("awsdns", "Amazon Route 53"),
    ("cloudfront.net", "Amazon CloudFront"),
    ("googledomains.com", "Google Cloud DNS"),
    ("ghs.googlehosted.com", "Google Cloud DNS"),
    ("azure-dns", "Azure DNS"),
    ("azurefd.net", "Azure Front Door"),
    ("akam.net", "Akamai Edge DNS"),
    ("edgekey.net", "Akamai"),
    ("dnsimple.com", "DNSimple"),
    ("gandi.net", "Gandi"),
    ("digitalocean.com", "DigitalOcean"),
)


@dataclass(frozen=True, slots=True)
class VerificationRecord:
    """One public TXT ownership-verification record (token always redacted)."""

    vendor: str
    label: str
    prefix: str
    deprecated: bool

    @property
    def redacted_record(self) -> str:
        """``google-site-verification=<redacted>`` - never the raw token."""
        prefix = self.prefix if self.prefix.endswith("=") else f"{self.prefix}="
        return f"{prefix}<redacted>"


@dataclass(frozen=True, slots=True)
class DomainObservations:
    """Public facts observed for one domain (``None`` = not observable)."""

    domain: str
    #: ``live`` (real probes), ``fixture`` (offline) or ``unavailable``.
    source: str
    mx: tuple[str, ...]
    mail_provider: str
    nameservers: tuple[str, ...]
    edge_provider: str
    www_cname: str | None
    spf_record: str | None
    dmarc_record: str | None
    dmarc_policy: str | None
    dkim: DkimProfile | None
    mta_sts: str | None
    caa_records: tuple[str, ...]
    dnssec: bool | None
    tls_protocol: str | None
    certificate_issuer: str | None
    certificate_not_after: str | None
    certificate_days_remaining: int | None
    headers_present: tuple[str, ...]
    headers_missing: tuple[str, ...]
    server_header: str | None
    cookies_missing_flags: tuple[str, ...] | None
    redirect_chain: tuple[str, ...]
    robots_txt: str | None
    security_txt: str | None
    llms_txt: str | None
    rdap: RdapProfile | None
    ct: CtProfile | None
    verification_records: tuple[VerificationRecord, ...]

    @property
    def headers_observed(self) -> bool:
        """True when the HTTP probe produced a header set to judge."""
        return bool(self.headers_present or self.headers_missing)


def unavailable_observations(domain: str) -> DomainObservations:
    """Nothing could be observed: every check degrades to ``NA``."""
    return DomainObservations(
        domain=domain,
        source="unavailable",
        mx=(),
        mail_provider=NOT_OBSERVED,
        nameservers=(),
        edge_provider=NOT_OBSERVED,
        www_cname=None,
        spf_record=None,
        dmarc_record=None,
        dmarc_policy=None,
        dkim=None,
        mta_sts=None,
        caa_records=(),
        dnssec=None,
        tls_protocol=None,
        certificate_issuer=None,
        certificate_not_after=None,
        certificate_days_remaining=None,
        headers_present=(),
        headers_missing=(),
        server_header=None,
        cookies_missing_flags=None,
        redirect_chain=(),
        robots_txt=None,
        security_txt=None,
        llms_txt=None,
        rdap=None,
        ct=None,
        verification_records=(),
    )


def _host(record: str) -> str:
    """``"10 mail.example.com"`` -> ``mail.example.com``; tolerate bare hosts."""
    return record.split(" ", 1)[-1].strip().rstrip(".").lower()


def provider_from(records: Iterable[str], table: Sequence[tuple[str, str]], fallback: str) -> str:
    """Map hostnames onto the first matching suffix in ``table``."""
    hosts = [_host(record) for record in records if record.strip()]
    if not hosts:
        return NOT_OBSERVED
    for host in hosts:
        for suffix, label in table:
            if host == suffix or host.endswith(f".{suffix}"):
                return label
    return fallback


def mail_provider_from_mx(mx: Sequence[str]) -> str:
    hosts = [_host(record) for record in mx if record.strip()]
    if hosts and all(not host for host in hosts):
        return "Null MX (no mail service)"
    return provider_from(mx, MAIL_PROVIDER_SUFFIXES, "Self-hosted / other mail")


def edge_provider_from_dns(ns: Sequence[str], cname: str | None = None) -> str:
    records = [*ns, *( [cname] if cname else [] )]
    return provider_from(records, EDGE_PROVIDER_SUFFIXES, "Self-hosted DNS")


def verification_records_from_txt(txt_records: Sequence[str]) -> tuple[VerificationRecord, ...]:
    """Match public TXT records against the known ownership-verification prefixes."""
    records: list[VerificationRecord] = []
    for record in txt_records:
        folded = record.strip()
        for prefix, vendor, label, deprecated in VENDOR_PATTERNS:
            if folded.lower().startswith(prefix.lower()):
                records.append(
                    VerificationRecord(vendor=vendor, label=label, prefix=prefix, deprecated=deprecated)
                )
                break
    return tuple(records)


def trust_file_status(records: Sequence[VerificationRecord]) -> Status:
    """FAIL only for duplicate same-vendor records or a deprecated legacy artifact.

    A single active ``google-site-verification`` / ``MS=`` record is a legitimate
    part of a working service and must never be reported as a stale trust file.
    """
    counts: dict[str, int] = {}
    for record in records:
        counts[record.vendor] = counts.get(record.vendor, 0) + 1
    if any(count >= 2 for count in counts.values()):
        return "FAIL"
    if any(record.deprecated for record in records):
        return "FAIL"
    return "PASS"


def trust_file_detail(records: Sequence[VerificationRecord]) -> str:
    """One-line, deterministic description of the verification-record state."""
    if not records:
        return "No public ownership-verification TXT records were observed."
    counts: dict[str, int] = {}
    labels: dict[str, str] = {}
    for record in records:
        counts[record.vendor] = counts.get(record.vendor, 0) + 1
        labels[record.vendor] = record.label
    parts = [
        f"{counts[vendor]}x {labels[vendor]}" if counts[vendor] > 1 else labels[vendor]
        for vendor in sorted(counts)
    ]
    return f"Ownership-verification TXT records: {', '.join(parts)}."


_DMARC_POLICY = re.compile(r"(?:^|;)\s*p\s*=\s*(none|quarantine|reject)", re.IGNORECASE)


def dmarc_policy_from(record: str | None) -> str | None:
    """``p=`` value of a DMARC record, or ``None`` when it cannot be read."""
    if not record:
        return None
    match = _DMARC_POLICY.search(record)
    return match.group(1).lower() if match else None


def spf_record_from(txt_records: Sequence[str]) -> str | None:
    """First ``v=spf1`` TXT record of the zone, if any."""
    return next((record for record in txt_records if record.lower().startswith("v=spf1")), None)


@dataclass(frozen=True, slots=True)
class TlsProfile:
    """Metadata of the leaf certificate served on port 443."""

    protocol: str | None = None
    issuer: str | None = None
    not_after: str | None = None
    days_remaining: int | None = None


@dataclass(frozen=True, slots=True)
class HttpProfile:
    """Headers, cookies, redirect chain and well-known files of the site root."""

    headers_present: tuple[str, ...] = ()
    headers_missing: tuple[str, ...] = ()
    server_header: str | None = None
    cookies_missing_flags: tuple[str, ...] | None = None
    redirect_chain: tuple[str, ...] = ()
    robots_txt: str | None = None
    security_txt: str | None = None
    llms_txt: str | None = None


def _issuer_label(certificate: object) -> str | None:
    """``organizationName (commonName)`` of a parsed certificate, if readable."""
    if not isinstance(certificate, dict):
        return None
    values: dict[str, str] = {}
    for rdn in certificate.get("issuer") or ():
        for key, value in rdn:
            values[str(key)] = str(value)
    organisation = values.get("organizationName")
    common = values.get("commonName")
    if organisation and common:
        return f"{organisation} ({common})"
    return organisation or common


async def tls_profile(domain: str) -> TlsProfile:
    """TLS handshake only: negotiated version, issuer and validity window."""
    context = ssl.create_default_context()
    writer = None
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(domain, 443, ssl=context, server_hostname=domain),
            timeout=HTTP_TIMEOUT_SECONDS,
        )
        ssl_object = writer.get_extra_info("ssl_object")
        certificate = ssl_object.getpeercert() if ssl_object else None
        protocol = ssl_object.version() if ssl_object else None
    except Exception:  # noqa: BLE001 - an unreachable TLS port only degrades a check
        return TlsProfile()
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass

    not_after: str | None = None
    days_remaining: int | None = None
    raw_expiry = certificate.get("notAfter") if isinstance(certificate, dict) else None
    if raw_expiry:
        try:
            expires = datetime.fromtimestamp(
                ssl.cert_time_to_seconds(raw_expiry), tz=timezone.utc
            )
            not_after = expires.date().isoformat()
            days_remaining = max((expires.date() - datetime.now(timezone.utc).date()).days, 0)
        except Exception:  # noqa: BLE001 - an odd notAfter only hides the badge
            not_after = None
    return TlsProfile(
        protocol=protocol,
        issuer=_issuer_label(certificate),
        not_after=not_after,
        days_remaining=days_remaining,
    )


def _cookie_flags(headers: httpx.Headers) -> tuple[str, ...] | None:
    """Cookie attributes missing from every ``Set-Cookie`` (``None``: no cookie)."""
    raw = headers.get_list("set-cookie")
    if not raw:
        return None
    joined = " ".join(raw).lower()
    missing: list[str] = []
    if "secure" not in joined:
        missing.append("Secure")
    if "httponly" not in joined:
        missing.append("HttpOnly")
    if "samesite" not in joined:
        missing.append("SameSite")
    return tuple(missing)


async def http_profile(domain: str) -> HttpProfile:
    """One plain GET of the site root plus the well-known files (no payload)."""
    chain: list[str] = []
    well_known: dict[str, str] = {}
    headers: httpx.Headers | None = None
    try:
        async with httpx.AsyncClient(
            follow_redirects=True,
            max_redirects=MAX_REDIRECTS,
            timeout=HTTP_TIMEOUT_SECONDS,
            headers={"user-agent": USER_AGENT},
            verify=True,
            trust_env=False,
        ) as client:
            try:
                first = await client.get(f"http://{domain}/", follow_redirects=False)
                location = first.headers.get("location", "")
                chain.append(
                    f"http://{domain}/ -> {first.status_code}" + (f" {location}" if location else "")
                )
            except Exception:  # noqa: BLE001 - plain HTTP may be closed
                pass
            try:
                response = await client.get(f"https://{domain}/")
                chain.extend(f"{hop.request.url} -> {hop.status_code}" for hop in response.history)
                final = response.request.url
                chain.append(f"{final.scheme}://{final.host}/ -> {response.status_code}")
                headers = response.headers
            except Exception:  # noqa: BLE001 - unreachable HTTPS degrades the check
                headers = None
            async def probe(path: str) -> tuple[str, str]:
                try:
                    response = await client.get(f"https://{domain}{path}")
                    return path, f"{path} -> {response.status_code}"
                except Exception:  # noqa: BLE001 - a missing file is not an error
                    return path, f"{path} -> unreachable"

            # Concurrent, so the worst case stays one timeout rather than four.
            for path, summary in await asyncio.gather(
                *(probe(path) for path in WELL_KNOWN_PATHS)
            ):
                well_known[path] = summary
    except Exception:  # noqa: BLE001 - never let one probe break the scan
        return HttpProfile(redirect_chain=tuple(chain))

    if headers is None:
        return HttpProfile(redirect_chain=tuple(chain))
    lowered = {name.lower() for name in headers.keys()}
    return HttpProfile(
        headers_present=tuple(name for name in SECURITY_HEADERS if name.lower() in lowered),
        headers_missing=tuple(name for name in SECURITY_HEADERS if name.lower() not in lowered),
        server_header=headers.get("server"),
        cookies_missing_flags=_cookie_flags(headers),
        redirect_chain=tuple(chain),
        robots_txt=well_known.get("/robots.txt"),
        security_txt=well_known.get("/.well-known/security.txt"),
        llms_txt=well_known.get("/llms.txt"),
    )


async def collect_observations(
    domain: str, *, dns: AsyncDnsClient | None = None
) -> DomainObservations:
    """Observe ``domain`` passively; every failure degrades instead of raising."""
    try:
        await validate_target(domain)
    except Exception:  # noqa: BLE001 - SSRF / DNS failure: nothing may be probed
        return unavailable_observations(domain)

    client = dns or AsyncDnsClient(timeout=DNS_TIMEOUT_SECONDS)
    (
        txt,
        mx,
        ns,
        caa,
        dnssec,
        dmarc_txt,
        mta_txt,
        www_cname,
        tls,
        http,
        rdap,
        ct,
        dkim,
    ) = await asyncio.gather(
        client.query_txt(domain),
        client.query_mx(domain),
        client.query_ns(domain),
        client.query_caa(domain),
        client.query_ds_dnskey(domain),
        client.query_txt(f"_dmarc.{domain}"),
        client.query_txt(f"_mta-sts.{domain}"),
        client.query_cname(f"www.{domain}"),
        tls_profile(domain),
        http_profile(domain),
        rdap_profile(domain),
        ct_profile(domain),
        dkim_profile(domain, dns=client),
    )
    if txt.degraded and mx.degraded and ns.degraded:
        return unavailable_observations(domain)

    cname = www_cname.records[0] if www_cname.records else None
    dmarc = next(
        (record for record in dmarc_txt.records if record.lower().startswith("v=dmarc1")), None
    )
    return DomainObservations(
        domain=domain,
        source="live",
        mx=mx.records,
        mail_provider=mail_provider_from_mx(mx.records),
        nameservers=ns.records,
        edge_provider=edge_provider_from_dns(ns.records, cname),
        www_cname=cname,
        spf_record=spf_record_from(txt.records),
        dmarc_record=dmarc,
        dmarc_policy=dmarc_policy_from(dmarc),
        dkim=dkim,
        mta_sts=next(
            (record for record in mta_txt.records if record.lower().startswith("v=stsv1")), None
        ),
        caa_records=caa.records,
        dnssec=None if dnssec.degraded else bool(dnssec.records or dnssec.ad_flag),
        tls_protocol=tls.protocol,
        certificate_issuer=tls.issuer,
        certificate_not_after=tls.not_after,
        certificate_days_remaining=tls.days_remaining,
        headers_present=http.headers_present,
        headers_missing=http.headers_missing,
        server_header=http.server_header,
        cookies_missing_flags=http.cookies_missing_flags,
        redirect_chain=http.redirect_chain,
        robots_txt=http.robots_txt,
        security_txt=http.security_txt,
        llms_txt=http.llms_txt,
        rdap=rdap,
        ct=ct,
        verification_records=verification_records_from_txt(txt.records),
    )


#: Header set of the offline fixture (fixed, never derived from a probe).
FIXTURE_HEADERS_PRESENT: Final[tuple[str, ...]] = (
    "X-Content-Type-Options",
    "Referrer-Policy",
)
FIXTURE_HEADERS_MISSING: Final[tuple[str, ...]] = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "Permissions-Policy",
)


def fixture_observations(domain: str = EXAMPLE_DOMAIN) -> DomainObservations:
    """Fixed offline profile for the test suite and ``USE_MOCK_SCANNER``.

    It is constant - the same values for every domain - and carries
    ``source="fixture"`` so it is never mistaken for a live probe.
    """
    return DomainObservations(
        domain=domain,
        source="fixture",
        mx=(f"10 mx1.{domain}", f"20 mx2.{domain}"),
        mail_provider="Self-hosted / other mail",
        nameservers=(f"ns1.{domain}", f"ns2.{domain}"),
        edge_provider="Self-hosted DNS",
        www_cname=f"www.{domain}",
        spf_record=f"v=spf1 include:_spf.{domain} ~all",
        dmarc_record=f"v=DMARC1; p=none; rua=mailto:dmarc@{domain}; fo=1",
        dmarc_policy="none",
        dkim=DkimProfile(
            selector="default",
            key_type="rsa",
            key_bits=2048,
            delegated_to=None,
            valid=True,
        ),
        mta_sts=None,
        caa_records=(),
        dnssec=False,
        tls_protocol="TLSv1.3",
        certificate_issuer="Let's Encrypt (R11)",
        certificate_not_after="2026-03-01",
        certificate_days_remaining=60,
        headers_present=FIXTURE_HEADERS_PRESENT,
        headers_missing=FIXTURE_HEADERS_MISSING,
        server_header="nginx/1.25.3",
        cookies_missing_flags=None,
        redirect_chain=(
            f"http://{domain}/ -> 301 https://{domain}/",
            f"https://{domain}/ -> 200",
        ),
        robots_txt="/robots.txt -> 200",
        security_txt=None,
        llms_txt=None,
        rdap=None,
        ct=None,
        verification_records=(
            VerificationRecord(
                vendor="google",
                label="Google Search Console",
                prefix="google-site-verification",
                deprecated=False,
            ),
            VerificationRecord(
                vendor="google",
                label="Google Search Console",
                prefix="google-site-verification",
                deprecated=False,
            ),
        ),
    )


__all__ = [
    "DNS_TIMEOUT_SECONDS",
    "CtProfile",
    "DkimProfile",
    "DomainObservations",
    "EDGE_PROVIDER_SUFFIXES",
    "EXAMPLE_DOMAIN",
    "HttpProfile",
    "MAIL_PROVIDER_SUFFIXES",
    "NOT_OBSERVED",
    "RdapProfile",
    "SECURITY_HEADERS",
    "TlsProfile",
    "VENDOR_PATTERNS",
    "VerificationRecord",
    "collect_observations",
    "dmarc_policy_from",
    "edge_provider_from_dns",
    "fixture_observations",
    "http_profile",
    "mail_provider_from_mx",
    "spf_record_from",
    "tls_profile",
    "trust_file_detail",
    "trust_file_status",
    "unavailable_observations",
    "verification_records_from_txt",
]
