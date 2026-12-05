"""Observation probes: RDAP redirects, CT thresholds and delegated DKIM.

Every probe runs against a mock transport or an injected DNS stub, so the suite
never opens a socket. The assertions follow the rule dictionary
(``DOM_RDAP_EXPIRY_LOCK``, ``DOM_CT_SUBDOMAIN_HYGIENE``, ``MAIL_DKIM_CONFIG``).
"""

from __future__ import annotations

import base64
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.checks.ct_log import ct_profile, summarize_ct_rows
from app.checks.dkim import dkim_profile
from app.checks.observations import EXAMPLE_DOMAIN, fixture_observations
from app.checks.pipeline import derive_statuses, public_observations
from app.checks.rdap import RdapProfile, rdap_profile, registered_domain
from app.net.dns_client import DnsResult


def _public_key(key_size: int) -> str:
    """Base64 DER SubjectPublicKeyInfo, the exact shape published in ``p=``."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    der = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(der).decode("ascii")


RSA_2048 = _public_key(2048)
RSA_1024 = _public_key(1024)


class FakeDns:
    """Ordered DNS stub: exact-name TXT/CNAME answers, empty for everything else."""

    def __init__(
        self,
        *,
        txt: dict[str, tuple[str, ...]] | None = None,
        cname: dict[str, tuple[str, ...]] | None = None,
    ) -> None:
        self.txt = dict(txt or {})
        self.cname = dict(cname or {})

    async def query_txt(self, name: str) -> DnsResult:
        return DnsResult(records=self.txt.get(name, ()))

    async def query_cname(self, name: str) -> DnsResult:
        return DnsResult(records=self.cname.get(name, ()))


RDAP_PAYLOAD = {
    "objectClassName": "domain",
    "ldhName": "example.com",
    "status": ["client transfer prohibited", "active"],
    "events": [
        {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2099-08-14T04:00:00Z"},
    ],
    "entities": [
        {
            "roles": ["registrar"],
            "vcardArray": [
                "vcard",
                [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar"]],
            ],
        }
    ],
}


async def test_rdap_profile_follows_the_bootstrap_redirect() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if request.url.host == "rdap.org":
            return httpx.Response(
                302, headers={"location": "https://rdap.example/domain/example.com"}
            )
        return httpx.Response(200, json=RDAP_PAYLOAD)

    profile = await rdap_profile("www.example.com", transport=httpx.MockTransport(handler))

    assert seen == [
        "https://rdap.org/domain/example.com",
        "https://rdap.example/domain/example.com",
    ]
    assert profile is not None
    assert profile.expiry == "2099-08-14"
    assert profile.days_remaining is not None and profile.days_remaining > 30
    assert profile.transfer_locked is True
    assert profile.compliant is True
    assert profile.registrar == "Example Registrar"


def test_registered_domain_handles_two_label_suffixes() -> None:
    assert registered_domain("www.example.co.uk") == "example.co.uk"
    assert registered_domain("example.com") == "example.com"


def test_rdap_status_matches_the_rule_dictionary() -> None:
    base = fixture_observations(EXAMPLE_DOMAIN)
    locked = replace(
        base,
        rdap=RdapProfile(
            expiry="2099-01-01",
            days_remaining=365,
            statuses=("client transfer prohibited",),
        ),
    )
    unlocked = replace(
        base,
        rdap=RdapProfile(expiry="2099-01-01", days_remaining=365, statuses=("active",)),
    )
    expiring = replace(
        base,
        rdap=RdapProfile(
            expiry="2026-01-01",
            days_remaining=5,
            statuses=("clientTransferProhibited",),
        ),
    )

    assert derive_statuses(locked)["DOM_RDAP_EXPIRY_LOCK"] == "PASS"
    assert derive_statuses(unlocked)["DOM_RDAP_EXPIRY_LOCK"] == "FAIL"
    assert derive_statuses(expiring)["DOM_RDAP_EXPIRY_LOCK"] == "FAIL"
    assert derive_statuses(base)["DOM_RDAP_EXPIRY_LOCK"] == "NA"


def _ct_rows(now: datetime) -> list[dict[str, str]]:
    return [
        {"name_value": "*.example.com", "not_before": (now - timedelta(days=10)).isoformat()},
        {"name_value": "www.example.com", "not_before": (now - timedelta(days=100)).isoformat()},
        {
            "name_value": "old.example.com\nwww.example.com",
            "not_before": (now - timedelta(days=400)).isoformat(),
        },
    ]


def test_ct_profile_is_cumulative_and_wildcards_are_neutral() -> None:
    now = datetime(2026, 12, 4, tzinfo=timezone.utc)
    profile = summarize_ct_rows(_ct_rows(now), now=now)

    assert profile is not None
    assert profile.unique_names == 3
    assert profile.recent_90d == 1
    assert profile.recent_365d == 2
    assert profile.has_wildcard is True
    assert profile.sprawl is False

    observations = replace(fixture_observations(EXAMPLE_DOMAIN), ct=profile)
    assert derive_statuses(observations)["DOM_CT_SUBDOMAIN_HYGIENE"] == "PASS"
    labels = {
        row["label"]: row["value"]
        for row in public_observations("DOM_CT_SUBDOMAIN_HYGIENE", observations)
    }
    assert "*.example.com" in labels["ct_names"]
    assert "1 issued in 90 days" in labels["ct_log"]
    assert "2 in 365 days" in labels["ct_log"]


def test_ct_profile_warns_on_issuance_churn_only() -> None:
    now = datetime(2026, 12, 4, tzinfo=timezone.utc)
    rows = [
        {
            "name_value": f"h{index}.example.com",
            "not_before": (now - timedelta(days=1)).isoformat(),
        }
        for index in range(51)
    ]
    profile = summarize_ct_rows(rows, now=now)

    assert profile is not None
    assert profile.sprawl is True
    observations = replace(fixture_observations(EXAMPLE_DOMAIN), ct=profile)
    assert derive_statuses(observations)["DOM_CT_SUBDOMAIN_HYGIENE"] == "WARN"


async def test_ct_empty_crt_sh_array_is_a_clean_observation() -> None:
    """crt.sh 200 + ``[]`` (apex-only zone) is an observation, never ``NA``."""
    queries: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "crt.sh"
        queries.append(dict(request.url.params))
        return httpx.Response(200, json=[])

    profile = await ct_profile(EXAMPLE_DOMAIN, transport=httpx.MockTransport(handler))

    assert queries == [{"q": EXAMPLE_DOMAIN, "output": "json"}]
    assert profile is not None
    assert (profile.total, profile.unique_names, profile.recent_90d) == (0, 0, 0)
    assert profile.recent_365d == 0
    assert profile.has_wildcard is False
    observations = replace(fixture_observations(EXAMPLE_DOMAIN), ct=profile)
    assert derive_statuses(observations)["DOM_CT_SUBDOMAIN_HYGIENE"] == "PASS"


async def test_ct_profile_retries_then_falls_back_to_certspotter() -> None:
    """crt.sh 503 twice -> one retry, then CertSpotter fills the same profile."""
    hosts: list[str] = []
    now = datetime.now(timezone.utc)
    issuances = [
        {
            "dns_names": ["example.com", "www.example.com"],
            "not_before": (now - timedelta(days=5)).isoformat(),
        },
        {
            "dns_names": ["*.example.com"],
            "not_before": (now - timedelta(days=200)).isoformat(),
        },
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        hosts.append(request.url.host)
        if request.url.host == "crt.sh":
            return httpx.Response(503)
        assert request.url.params["domain"] == EXAMPLE_DOMAIN
        assert request.url.params["include_subdomains"] == "true"
        return httpx.Response(200, json=issuances)

    profile = await ct_profile(
        EXAMPLE_DOMAIN, transport=httpx.MockTransport(handler), retry_delay=0.0
    )

    assert hosts == ["crt.sh", "crt.sh", "api.certspotter.com"]
    assert profile is not None
    assert profile.total == 2
    assert profile.unique_names == 3
    assert profile.recent_90d == 1
    assert profile.recent_365d == 2
    assert profile.has_wildcard is True
    observations = replace(fixture_observations(EXAMPLE_DOMAIN), ct=profile)
    assert derive_statuses(observations)["DOM_CT_SUBDOMAIN_HYGIENE"] == "PASS"


async def test_ct_profile_is_na_when_both_sources_fail() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(502)

    profile = await ct_profile(
        EXAMPLE_DOMAIN, transport=httpx.MockTransport(handler), retry_delay=0.0
    )

    assert profile is None
    observations = replace(fixture_observations(EXAMPLE_DOMAIN), ct=None)
    assert derive_statuses(observations)["DOM_CT_SUBDOMAIN_HYGIENE"] == "NA"


def _dkim_record(key_type: str, key: str) -> str:
    return f"v=DKIM1; k={key_type}; p={key}"


async def test_dkim_follows_one_cname_hop_to_the_provider() -> None:
    selector = "selector1"
    name = f"{selector}._domainkey.{EXAMPLE_DOMAIN}"
    target = "selector1-example._domainkey.example.onmicrosoft.com"
    dns = FakeDns(
        txt={target: (_dkim_record("rsa", RSA_2048),)},
        cname={name: (target,)},
    )

    profile = await dkim_profile(EXAMPLE_DOMAIN, dns=dns)  # type: ignore[arg-type]

    assert profile is not None
    assert profile.selector == selector
    assert profile.delegated_to == target
    assert profile.valid is True
    assert profile.strong is True

    observations = replace(fixture_observations(EXAMPLE_DOMAIN), dkim=profile)
    assert derive_statuses(observations)["MAIL_DKIM_CONFIG"] == "PASS"
    evidence = public_observations("MAIL_DKIM_CONFIG", observations)
    delegation = next(row for row in evidence if row["label"] == "dkim_delegation")
    assert target in delegation["value"]
    assert "p=<redacted>" in evidence[0]["value"]


async def test_dkim_weak_rsa_key_warns() -> None:
    dns = FakeDns(
        txt={f"default._domainkey.{EXAMPLE_DOMAIN}": (_dkim_record("rsa", RSA_1024),)}
    )

    profile = await dkim_profile(EXAMPLE_DOMAIN, dns=dns)  # type: ignore[arg-type]

    assert profile is not None
    assert profile.valid is True
    assert profile.strong is False
    observations = replace(fixture_observations(EXAMPLE_DOMAIN), dkim=profile)
    assert derive_statuses(observations)["MAIL_DKIM_CONFIG"] == "WARN"


async def test_dkim_absent_is_na() -> None:
    profile = await dkim_profile(EXAMPLE_DOMAIN, dns=FakeDns())  # type: ignore[arg-type]

    assert profile is None
    observations = replace(fixture_observations(EXAMPLE_DOMAIN), dkim=None)
    assert derive_statuses(observations)["MAIL_DKIM_CONFIG"] == "NA"
