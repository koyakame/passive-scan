# Active Context — Passive Scan (PS)

## Done 2026-12-04 (domain-specific T0 / scan_result 2.1.0)
`app/checks/observations.py` は実測の受動観測（DNS + ルート GET + TLS ハンドシェイク、DNS 4s / HTTP 5s、プローブ単位で `NA` 縮退、SSRF ガード必須、検証トークンは `<redacted>`）。`app/checks/pipeline.py` が観測→20 チェックを決定的に生成し、fixture 経路（`USE_MOCK_SCANNER` / `PASSIVE_LOOKUPS_ENABLED=false`）と共通。
T0 は `environment`（mail/edge/tls、未観測は `Not observed`）、`public_evidence`（masker は `evidence.public` を保持）、`summary.passed_highlights` を追加。`top_critical_issues` はカテゴリのラウンドロビンで分散。`DOM_PUBLIC_TRUST_FILES` は同一ベンダー 2 件以上 or 旧ベンダー残存のみ FAIL。

## Verified 2026-12-04
`pytest` 111 passed（ネットワーク非使用）。`npm run build` 9 pages / `npx tsc --noEmit` / `npm test` 4 passed。実測スモーク: example.com で Cloudflare NS・TLSv1.3・DMARC reject を取得。

## Next
1) 本番 `.env` で `PASSIVE_LOOKUPS_ENABLED=true` を確認（未設定時は fixture プロファイル）。2) RDAP 有効期限と CT ログ件数は未観測（`NA`）→ 収集実装。3) DKIM セレクタ探索は未実装（`NA`）。
