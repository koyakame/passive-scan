# Progress — Passive Scan (PS)

## T0 launch roadmap

- [x] **Step 1 — Scaffolding, contracts, memory bank**
  Directory skeleton, `.clinerules`, `.gitignore`, env templates, 5 memory-bank files,
  Japanese architecture doc, `scan_result` + `rule_entry` schemas.
- [x] **Step 1-B — 3-axis grand design**
  Tier independence (T0–T3) + feature flags, support axis (S0–S3), AI gateway (cloud/hybrid/local),
  `support_and_ai_config.schema.json`, new env placeholders, `.clinerules` workspace & gateway rules.
- [x] **Step 2 — Backend async skeleton**
  `pyproject.toml`, `backend/.venv`, `docker-compose.yml` (file only), FastAPI app factory,
  `/healthz`, `X-Internal-Secret` auth, SSRF validator, signed `/internal/scan`, job status,
  ARQ worker, Redis wiring, `ai_gateway` skeleton, and mocked `pytest` smoke tests.
  Done when all mocked-Redis/network `pytest` smoke tests pass under `devagent`.
  Note: run #1 surfaced one real `ai_gateway` bug (connect error not falling back to cloud);
  fixed, then all 71 cases re-verified by direct execution (guard caps `pytest` at 1 run/task).
  Re-run (clean layout): `app/core` (config/security/validators/ssrf/store), `app/scoring`,
  `app/schemas`, `app/workers` (mock scanner + ARQ), `app/api/v1` (health + scans),
  `app/ai_gateway` (base/transport/router). Legacy modules + 3 old tests deleted;
  4 new suites added — 109 offline tests green.
- [ ] **Step 3 — 20 check plugins + rule dictionary**
  All checks under `backend/app/checks/`, trilingual entries (ja/en/zh-HK) under
  `shared/rules_dict/checks/`. Done when every check has mocked-network tests.
- [ ] **Step 4 — Scoring engine + caps + golden tests**
  Normalization, WARN rounding, grade mapping, 3 caps, deterministic ordering.
  Done when golden fixtures reproduce expected scores bit-for-bit.
- [x] **Step 4-B — `locale` schema/API support + deterministic rendering**
  `app/rendering/{loader,renderer}.py` (sandboxed Jinja2, ja/en/zh-HK, T0 hides
  `technical_spec`/`verification_step`, one vendor email per role) ·
  `ScanRequest`/`ScanResult.locale` + `ScanResult.rendered` mirrored in
  `scan_result.schema.json` · worker renders on completion ·
  `GET /api/v1/scans/{job_id}?locale=` re-renders without touching the stored job ·
  111 offline tests green.
- [ ] **Step 5 — T0 frontend**
  Astro + Tailwind page, Turnstile widget, Pages Functions (rate limit, KV cache, polling),
  masked result rendering. Done when a real scan renders end-to-end.
  Implemented (Batch 1–4-2b: pages, islands, BFF, KV 24h cache, IP rate limit, trilingual
  legal copy aligned with the pseudonymous rate-limit hash). Portable build landed: Tailwind v3,
  no adapter/workerd in dev, Astro compiler via the WASI binding on non-AVX2 hosts
  (`npm test` 4 green, `npm run build` emits 9 pages, `npm run dev` serves 200).
  Remaining: one end-to-end run under `wrangler pages dev dist` on an AVX2 host (workerd itself
  still needs AVX2).
- [ ] **Step 6 — Deploy & launch**
  Cloudflare Pages + Tunnel + Proxmox VM (`proxmox-admin` Docker Compose startup),
  secrets from `/etc/secrets/`, smoke test, monitoring. Done when a public T0 scan works unattended.

## Post-launch tiers

- [ ] **T1 — Full report**: unmasked evidence, full vendor instructions, PDF, 7-day history.
- [ ] **T2 — Continuous monitoring**: scheduled rescans, diff alerts, R2 archive, multi-domain.
- [ ] **T3 — Partner co-branding**: `tenant_id` white-label, partner API, tenant isolation.

## Orthogonal support / AI milestones (independent of tiers)

- [ ] **S1 — Email AI support**: Cloudflare Email Workers → orchestrator, grounding + escalation.
- [ ] **S2 — Web chat**: SSE streaming on the same orchestrator and read-only tools.
- [ ] **S3 — WebRTC voice**: STT → orchestrator → TTS; enabled only when TTFA < 1.5s locally.
- [ ] **A2/A3 — AI routing**: hybrid `task_routes`, then local-first for S1 email.

## Definitions of done (global)

- No active/intrusive scanning, no PII storage, no LLM in scoring, no vendor LLM SDKs.
- SSRF guard blocks loopback, RFC1918, link-local, and CGNAT/Tailscale ranges before outbound probes.
- All external calls time out at 5s and degrade to `NA`.
- New backend modules ship with mocked-network `pytest` tests (`devagent` runs no `docker`/`sudo`).
- All shared schemas validate after every change.
