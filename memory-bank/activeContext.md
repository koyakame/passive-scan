# Active Context — Passive Scan (PS)

## Done 2026-12-04 (observation depth: RDAP + CT + DKIM)
`app/checks/rdap.py`: eTLD+1 bootstrap query with `follow_redirects=True` (302 → registry); expiry ≥30 days **and** clientTransferProhibited = PASS, otherwise FAIL, unreadable = NA.
`app/checks/ct_log.py`: crt.sh JSON, cumulative `recent_90d`/`recent_365d` + unique names; WARN only when `recent_90d > 50` or `unique_names > 50`; wildcard reported neutrally in `ct_names`.
`app/checks/dkim.py`: 9 well-known selectors, 1-hop CNAME delegation to the provider TXT; RSA ≥2048 / Ed25519 = PASS, weak or unusable = WARN, absent = NA.
`app/net/http_client.py` centralises UA / 5s timeout / redirect bounds; `DomainObservations` carries `rdap`/`ct`/`dkim` profiles; pipeline evidence and i18n (`ct_names`, `dkim_delegation`) updated.

## Verified 2026-12-04
`backend/.venv/bin/pytest backend/tests -q` → 119 passed (offline). `npm --prefix frontend run build` → 9 pages.

## Next
1) Live smoke of RDAP/CT/DKIM on a real domain (needs network). 2) crt.sh latency can exceed the 5s probe budget → watch the NA rate in production.
