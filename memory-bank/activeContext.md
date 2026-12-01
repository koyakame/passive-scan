# Active Context — Passive Scan (PS)

## Focus
**Step 2 re-run — clean backend layout landed** (109 tests green, single `pytest` run).

## Landed & verified
`app/core/{config,security,validators,ssrf,store}.py` (DNS SSRF guard, in-flight dedup) / `app/scoring/{registry,engine,masker}.py` / `app/schemas/scan.py` / `app/workers/{mock_scanner,worker}.py` / `app/api/v1/{health,scans}.py` (`/healthz`, `/readyz`, `/api/v1/scans`) / `app/main.py` / `app/ai_gateway/{base,openai_compat,router}.py`. Legacy `app/{config,security,store,worker,presentation}.py`, `ai_gateway/client.py` and 3 old tests deleted. New suites: `test_core`, `test_scoring`, `test_api`, `test_workers` (kept `test_ai_gateway`).

## Next task (resume here)
1) Step 3: 20 check plugins under `app/checks/<category>/` + trilingual rule YAML; replace `mock_scanner` in `worker.scan_job`.
2) Add mocked-network tests per check (httpx `MockTransport` + injected resolver).
3) Step 4 golden fixtures; `engine.py` already implements the 3 caps + WARN rounding.
