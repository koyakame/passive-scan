# Tech Context — Passive Scan (PS)

## Verified Toolchain & Execution Boundary
- **Python**: 3.12.3 (`/usr/bin/python3`), project virtualenv at `backend/.venv`
- **Node.js / npm**: Node 22.23.5 / npm 10.9.9 (Never run Astro with Node under 22)
- **Validation**: `jsonschema` 4.10.3, `PyYAML` 6.0.1
- **Execution boundary (`devagent`)**:
  - `devagent` has NO `sudo` and NO `docker` socket access. Never run `docker compose` or `sudo` from Cline; container lifecycle is managed externally by `proxmox-admin`.
  - Run backend tests strictly via `backend/.venv/bin/pytest backend/tests -q`.

## Backend (Origin — Proxmox Ubuntu VM)
- **Stack**: Python 3.12+, FastAPI, Pydantic v2, Redis 7 + ARQ (async worker queue).
- **Passive Probe Libraries**: `dnspython` (DNS/SPF/DMARC/DKIM/MX/CAA), `httpx` (HTTPS headers, `crt.sh`, RDAP), `cryptography` (TLS cert parsing). No active port scanners.
- **Testing**: `pytest`, `pytest-asyncio`; mock network via `httpx.MockTransport` and injected DNS resolver (no `respx` or `vcr`).
- **AI Gateway**: `backend/app/ai_gateway/` is the ONLY AI egress, using OpenAI-compatible HTTP via `httpx`. **No vendor LLM SDKs** (`openai`, `anthropic`, `google-genai`, etc. are forbidden in feature code).
- **Hong Kong Region Rule**: `CLOUD_AI_BASE_URL` must use DeepSeek API or GCP Vertex AI endpoints; never use direct Google AI Studio (`generativelanguage.googleapis.com`).

## Frontend & Edge (Cloudflare)
- **Stack**: Astro + TypeScript + Tailwind CSS on Cloudflare Pages + Pages Functions / Workers.
- **Storage & Protection**: Cloudflare KV (24h result cache, rate limits), R2 (T2 report archive), Turnstile.
- **Free Tier Guardrails**: 100k requests/day; KV reads 100k/day, **writes 1k/day** (coalesce writes; write to KV only on scan completion, never per-step).

## Support & AI Routing Invariants
- **Zero-LLM Scan Core**: The 20-check engine and scoring are 100% deterministic rule-based code; never invoke an LLM during scan execution.
- **Support Channels**: `S0` (form + deterministic email, always on), `S1` (Email Workers → async AI reply), `S2` (authenticated SSE web chat), `S3` (WebRTC voice). Escalate to human when confidence is below `0.85` or intent is blocked.
- **AI Gateway Modes**: `AI_GATEWAY_MODE` (`cloud` | `hybrid` | `local`) with `AI_FALLBACK_TO_CLOUD=true` and `local_timeout_ms` (default `3000`). Local targets (`Ollama` / `llama.cpp` / `exo`) live strictly on private LAN / Tailscale.

## Secrets & Environment Ownership
- **Production**: Injected via `/etc/secrets/` (Docker secrets).
- **Local Dev**: Strictly per-subproject (`backend/.env.example`, `frontend/.env.example`). Root-level `.env` files are forbidden.
- **Key Variables**:
  - Backend: `APP_ENV`, `REDIS_URL`, `WORKER_CONCURRENCY`, `INTERNAL_API_SECRET`, `SCAN_TIMEOUT_SECONDS` (default `60`), `ENABLE_T1_BILLING`, `ENABLE_T2_MONITORING`, `ENABLE_T3_PARTNER_TENANTS`, `SUPPORT_LEVEL`, `AI_GATEWAY_MODE`, `CLOUD_AI_BASE_URL`, `CLOUD_AI_API_KEY`, `LOCAL_AI_BASE_URL`, `AI_FALLBACK_TO_CLOUD`.
  - Frontend: `PUBLIC_SITE_URL`, `PUBLIC_TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET_KEY`, `BACKEND_TUNNEL_URL`, `INTERNAL_API_SECRET`.

## Security & Code Conventions
- **SSRF Protection**: Every outbound DNS/HTTP probe must resolve and block loopback (`127.0.0.0/8`), RFC1918 private (`10/8`, `172.16/12`, `192.168/16`), link-local (`169.254/16`), and CGNAT/Tailscale (`100.64/10`) ranges before connecting.
- **Checks & Rules**: `backend/app/checks/<category>/<check_id_lower>.py` paired with trilingual (`ja`, `en`, `zh-HK`) `shared/rules_dict/checks/<category>/<CHECK_ID>.yaml` validated against `shared/schemas/rule_entry.schema.yaml`.
- **Schemas**: Scan results validate against `shared/schemas/scan_result.schema.json` (Draft 2020-12); runtime config validates against `shared/schemas/support_and_ai_config.schema.json`.
- **Timeouts & Logging**: 5s timeout per external network call; bounded DKIM selector probes. Domains may be logged; **client IPs, email addresses, and secrets must never be logged**.

## Allowed Verification Commands (`devagent`)
```bash
backend/.venv/bin/pytest backend/tests -q
npm --prefix frontend run dev
npm --prefix frontend run build
