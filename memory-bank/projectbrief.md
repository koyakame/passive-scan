# Project Brief — Passive Scan (PS)

## One-liner

Passive, zero-touch external security audit for SMBs: enter a domain, get a deterministic
20-check / 100-point A–F report with trilingual (`ja`, `en`, `zh-HK`) remediation instructions.

## Business model — OPC, zero-touch

- One-person company (OPC). No sales calls, no manual per-scan work, no account managers.
- Fully asynchronous: scan is queued, computed by workers, cached, then served as JSON/HTML.
- Free T0 audit is the acquisition hook; paid tiers monetize depth, history and monitoring.
- Fixed cost target: Cloudflare free tier + one Proxmox VM (no managed DB, no k8s).

## Tier ladder

| Tier | Name | Scope | Deliverable | Billing |
|---|---|---|---|---|
| T0 | Free Quick Audit | 1 domain, 24h cache | masked summary, grade, top 3 critical issues | Free (hook) |
| T1 | Full Report | 1 domain | full evidence, `ja`/`en`/`zh-HK` vendor instructions, PDF, 7-day history | TBD |
| T2 | Continuous Monitoring | multiple domains, scheduled | change alerts, R2 archive, long history | TBD (monthly) |
| T3 | Partner / White-label | `tenant_id` | co-branded reports, partner API, tenant isolation | TBD |

## Orthogonal axes (Step 1-B)

- **Service tiers T0–T3**: independently shippable, gated by runtime feature flags.
- **Support S0–S3**: structured form (no AI) → email AI → web chat → WebRTC voice; S0 is the
  always-available fallback and the T0 exit.
- **AI routing A1–A3**: one OpenAI-compatible gateway, `cloud` / `hybrid` / `local`, local-first for
  S1 email; voice stays cloud/hybrid until local TTFA < 1.5s.

## Non-negotiables

- Passive public protocols only: DNS, HTTPS/TLS, HTTP headers, CT logs, RDAP.
- No active/intrusive scanning: no port scanning, no brute force, no exploit payloads, and no
  probing of loopback, private RFC1918, or Tailscale (`100.64/10`) IP ranges.
- No customer PII stored. The scan target is a domain name only.
- 100% deterministic checks and scoring across all tiers (T0–T3); no LLM anywhere in the scoring path.
- Graceful degradation: a failing external call yields `NA`, never a failed job.
- Secrets never committed; env templates only inside `backend/` and `frontend/`.
- The three axes (tiers, support, AI) deploy independently; AI never touches the scan/scoring path.

## Out of scope (v1)

Penetration testing, vulnerability exploitation, port scanning, credential testing,
dark-web monitoring, endpoint/network agents, customer PII ingestion.

## Success criteria

- Steps 1–6 complete: contracts, async backend, 20 checks, scoring, T0 frontend, deploy.
- T0 cache hit p95 < 2s; full scan < 60s.
- Zero manual intervention for a standard T0 scan.
