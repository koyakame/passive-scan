# System Patterns — Passive Scan (PS)

## Edge / Origin separation

```
Browser
  │ HTTPS
  ▼
Cloudflare Pages (Astro static) + Pages Functions / Workers   [free tier: 100k req/day]
  ├─ Turnstile verification on POST /api/scan
  ├─ IP rate limit counter in KV
  ├─ Result cache lookup in KV (TTL 24h)
  └─ Signed internal call (X-Internal-Secret: INTERNAL_API_SECRET)
        │
        ▼  Cloudflare Tunnel (cloudflared, outbound only; origin IP never exposed)
Proxmox VM (Docker Compose)
  FastAPI (internal API only) → Redis (queue/state) → ARQ workers
  ARQ workers → 20 check plugins → scoring → rule-dictionary rendering   [zero-LLM]
  Support Orchestrator (S0–S3) → AI Gateway → cloud API / local LLM      [optional, off scan path]
        │
        ▼  passive lookups only (with SSRF IP guard)
DNS / HTTPS / crt.sh / RDAP
```

- **Why split:** Cloudflare absorbs abuse and TLS termination for free; the home Proxmox VM stays
  unlisted, needs no inbound ports, static IP or certificate management.
- **KV write quota is tight** (free tier): write only when a job completes, coalesce writes, and
  deduplicate concurrent requests for the same domain through an in-flight lock.
- **Origin never trusts the edge blindly:** `/internal/*` requires `X-Internal-Secret` matching
  `INTERNAL_API_SECRET`; only Pages Functions can reach it through the Tunnel.

## Three orthogonal axes

| Axis | Values | Purpose | Controlled by |
|---|---|---|---|
| Service tier | T0–T3 | commercial entitlement, independent shippability | `ENABLE_T1_BILLING`, `ENABLE_T2_MONITORING`, `ENABLE_T3_PARTNER_TENANTS` |
| Support channel | S0–S3 | how customers get help; S1–S3 share one orchestrator | `SUPPORT_LEVEL` + `support_channels` config |
| AI inference | `cloud` / `hybrid` / `local` | where LLM inference runs | `AI_GATEWAY_MODE` + `task_routes` |

- No axis may require another axis to ship: T0 works with S0 and no AI; S0 works with zero AI;
  the 20-check engine never calls the AI gateway.
- T0 exits with Free Score + S0 structured form + waitlist. No Stripe, no T1 account, no rescan.
- Tier flags default to `false`; only T0 is on by default.

## Support orchestration (S0–S3)

- S0 = structured web form + FAQ deflection + deterministic template email. No AI, always available.
- S1 = Cloudflare Email Workers → signed internal call → Support Orchestrator → async email reply.
- S2 = authenticated/post-scan web chat over SSE, same orchestrator and same read-only tools.
- S3 = browser WebRTC audio: STT → orchestrator → TTS streaming; no carrier/SIP dependency.
- Grounding is limited to `shared/rules_dict/` YAML + FAQ. Tools are read-only (scan result, rules,
  FAQ); the orchestrator can never mutate scores or `scan_result`.
- Escalate to a human below `confidence_threshold` (default 0.85) and on `blocked_intents`
  (`refund_promise`, `legal_guarantee`, `manual_server_fix`).

## AI gateway (OpenAI-compatible)

- `backend/app/ai_gateway/` is the only AI egress. Feature code imports it, never vendor SDKs.
- Wire format: OpenAI-compatible `POST /v1/chat/completions` plus STT/TTS audio adapters.
- Modes: `cloud`, `hybrid` (per-task `task_routes`), `local` (Ollama / llama.cpp / exo on a private
  LAN or Tailscale). Switching is config-only.
- Circuit breaker: local calls time out at `local_timeout_ms` (default 3000); with
  `fallback_to_cloud=true` the request transparently retries on cloud and emits `ai_fallback`.
- Migration order: S1 async email first → S2 hybrid → S3 voice stays cloud/hybrid until local
  TTFA < 1.5s.

## Request pipeline (T0)

1. `POST /api/scan {domain, turnstile_token}` → Turnstile verify (fail → 403).
2. IP rate limit via KV counter (fail → 429 with `Retry-After`).
3. Normalize domain (lowercase, strip scheme/path/trailing dot, reject IP literals and public suffixes).
4. Cache lookup `kv:scan:{sha256(domain)}:{schema_version}`; hit → return `cached: true`.
5. Miss → signed `POST /internal/scan` (`X-Internal-Secret`) → FastAPI enqueues ARQ job → `202 {job_id}`.
6. Frontend polls `GET /api/scan/{job_id}` until `complete` (or `partial`), then renders.
7. On completion the edge writes the full JSON to KV with a 24h TTL (single write).

## T0 full compute, presentation-layer masking

- The origin **always computes all 20 checks** and stores the complete result with
  `masked: false`, including evidence, error detail and full vendor instructions.
- Masking is a pure presentation function: `apply_tier_view(result, tier, entitlements) → DTO`.
  It never mutates stored data and never triggers a rescan.
- Cached blob is tier-agnostic; the KV key excludes tier intentionally.
- **T1 upgrade = entitlement change only**: the same cached result is unmasked instantly, so the
  upsell path is seamless and costs zero compute.

| Field | T0 | T1+ |
|---|---|---|
| `id`, `category`, `status`, `points_*`, `assignee_role` | shown | shown |
| `evidence` | `{"redacted": true}` | full |
| `error` | generic code only | detailed |
| `vendor_instruction.technical_spec` | hidden | full |
| remediation text | short summary | `ja` / `en` / `zh-HK` full |
| `top_critical_issues` | max 3 | all FAIL/WARN |
| `masked` | `true` | `false` |

## Job lifecycle

`queued → running → complete | partial | failed`

- `partial`: some checks are `NA` (external outage) but a grade is still publishable.
- `failed`: infrastructure error only (Redis/worker crash). Never caused by a single check.
- Idempotency: one in-flight job per normalized domain; re-requests attach to it.

## Plugin contract

```
backend/app/checks/<category>/<check_id_lower>.py   # e.g. mail_spf_exists.py
  CHECK_ID: str          # e.g. "MAIL_SPF_EXISTS"
  CATEGORY: Literal["mail", "web", "domain"]
  POINTS_MAX: int        # static weight from the registry
  ASSIGNEE_ROLE: Literal["dns_admin", "web_vendor", "internal_ops"]
  async def run(ctx: CheckContext) -> CheckResult
```

- `CheckContext` carries the target domain, timeout policy, SSRF-guarded resolver/HTTP client
  (blocking loopback, RFC1918, link-local, and CGNAT/Tailscale `100.64/10` IPs before connecting),
  and injectable mocks for deterministic tests.
- Checks never compute totals, grades or caps; `backend/app/scoring/` owns that.
- Every run emits a result — `NA` on failure — so a job always has exactly 20 entries.

## Determinism rules

- No wall clock, randomness or LLM in scoring; `scanned_at` is recorded only.
- The AI gateway is never on the scan path; S0–S3 or AI failures cannot mutate `scan_result`.
- Fixed ordering: `points_max` desc, then check `id` asc.
- Same input + same rule dictionary + same `schema_version` ⇒ identical output.

## Error taxonomy

`SSRF_BLOCKED`, `DNS_TIMEOUT`, `DNS_NXDOMAIN`, `TLS_HANDSHAKE_FAILED`, `HTTP_TIMEOUT`,
`HTTP_5XX`, `CT_SOURCE_UNAVAILABLE`, `RDAP_TIMEOUT`, `RDAP_RATE_LIMITED`, `INTERNAL_ERROR`.
