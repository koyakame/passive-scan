"""Passive network helpers: DNS, HTTP and TLS.

Every helper enforces ``settings.scan_timeout_seconds`` (default 5 s) and returns a
normalized result object with an ``error`` code instead of raising, so a single
unreachable external service degrades one check to ``NA`` and never aborts a scan.
Only public, read-only protocols are used: no port scanning, no SMTP connection,
no payload submission.

Status (Step 3, in progress): ``dns_client`` landed; ``http_client`` (SSRF guard +
manual redirects) and ``tls_client`` are the next write and are re-exported below
as soon as they exist.
"""

from __future__ import annotations

from app.net.dns_client import AsyncDnsClient, DnsResult, parse_caa_record, parse_mx_record

__all__ = [
    "AsyncDnsClient",
    "DnsResult",
    "parse_caa_record",
    "parse_mx_record",
]
