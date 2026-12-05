# Active Context — Passive Scan (PS)

## Done 2026-12-05 (CT log resilience)
`app/checks/ct_log.py`: query is the bare domain (`q={domain}`, no `%.` prefix) so apex-only zones are covered; `crt.sh` 200 + `[]` is a clean profile (zeros, PASS), not NA.
Timeout 12s + one retry after 1s on timeout or 429/502/503/504; fallback to `api.certspotter.com/v1/issuances?domain=…&include_subdomains=true&expand=dns_names` (6s) mapped into the identical `CtProfile`; NA only when both sources fail.
`MAX_CT_ENTRIES_PARSED = 5000` bounds both sources; `CtProfile.total` added (certificate count); cumulative `recent_365d` and the 50-name/50-issuance WARN thresholds unchanged.

## Verified 2026-12-05
`backend/.venv/bin/pytest backend/tests -q` → 122 passed (offline; +3 CT tests: `[]`, retry→CertSpotter, both-fail NA).

## Next
1) Read `memory-bank/activeContext.md` first next session. 2) Live smoke on a real domain (needs network) to confirm the NA rate drops.

