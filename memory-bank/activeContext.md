# Active Context — Passive Scan (PS)

## Done 2026-12-05 (Phase 2A backend + edge T1 report layer)
- Origin: `app/reporting/report.py` (`build_report` / `build_sample_report`), `GET /api/v1/reports/{scan_id}?locale=` (404 `REPORT_NOT_FOUND`); tests `backend/tests/test_reporting.py`.
- Edge: `functions/api/report/[id].ts` — `sample` public; real UUID ids need `t1_unlock:<id>` KV token (`X-T1-Unlock-Token` / `?token=`) or `T1_DEV_UNLOCK_TOKEN` (preview only), else `403 REPORT_LOCKED` before any origin call; `no-store`.
- `_shared.ts`: `REPORT_TIER`, `SAMPLE_SCAN_ID`, `isReportId`, `t1UnlockKey`, `readUnlockToken`, `secureEquals`, `isUnlocked`; tests `frontend/tests/report_function.test.ts`.

## Done 2026-12-05 (Room-2 + Room-3 frontend)
- `ScoreResult.astro`: top-3 titles sealed; CTA → `/report/sample`, unlock → `/report/<job_id>` (forwards an existing `?token=`).
- `src/pages/[...locale]/report/[id].astro`: navy `#0B1120`/`#111827`, gold `#D4AF37`, emerald `#10B981`, `is:global` `.rp-*` glass cards, `@media print` white; prerenders only `sample`, id read from `location.pathname`.
- `lib/scan-client.ts`: `fetchReport()` sends `X-T1-Unlock-Token` (never the query string); `public/_redirects` proxies `/report/*`, `/ja/report/*`, `/zh-HK/report/*` onto the sample shell (200, URL kept).
- `i18n/ui.ts`: `report.*` copy (ja/en/zh-HK) + `REPORT_LOCKED` / `REPORT_NOT_FOUND` / `INVALID_REPORT_ID`.

## Next
1) Unlock-token issuance (purchase → `t1_unlock:<scan_id>` KV write) is not implemented yet.
2) Optional: server-side PDF export beyond browser print.

## Verified 2026-12-05 — `astro check` 0 errors; `npm --prefix frontend test` 8 passed; `npm --prefix frontend run build` 12 pages incl. `/report/sample/`, `/ja/report/sample/`, `/zh-HK/report/sample/`; backend pytest 124 passed (previous run).


