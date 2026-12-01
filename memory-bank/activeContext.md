# Active Context — Passive Scan (PS)

## Focus
Container `ImportError` fixed; suite green (**111 passed**, 1 run). Step 3 still mid-task.

## Landed (`py_compile` + `IMPORTS_OK`)
`engine.build_summary` = thin alias of `calculate_scan_summary` (canonical name used in `app/`);
`config.py` only passes `env_file` when readable (`_readable_env_file`) so an unreadable `.env`
can no longer crash startup, and `resolve_shared_dir()` (`SHARED_DIR` or parent walk → `<repo>/shared`
on host, `/app/shared` in Docker) replaces the layout-dependent `parents[3]`;
`worker.scan_result_schema_path()` resolves it lazily; `mock_scanner.MOCK_STATUSES` remapped to
canonical ids; contract refactor
(20 ids/100 pts, `SCHEMA_VERSION=2.0.0`, `CAP_MAIL_SPF_AND_DMARC_MISSING`, A90/B75/C60/D40, FAIL-first
issues) now reflected in `test_scoring.py`/`test_workers.py`.

## Resume, in order
1) `app/net/{http_client,tls_client}.py` (+ restore `app/net/__init__` exports). 2) `app/checks/{base,runner}.py` + `mail/web/domain` plugins. 3) `worker.py` real pipeline behind `use_mock_scanner`. 4) Offline check/pipeline suites + `conftest` fixture `use_mock_scanner=True`. 5) `py_compile` sweep, one `pytest -v`, `progress.md`. Masking stays presentation-only (arch §9); `docs/architecture.md` §6/§7 tables still stale.
