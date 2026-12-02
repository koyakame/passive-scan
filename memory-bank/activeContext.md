# Active Context — Passive Scan (PS)

## Done
2-VM 構成を記録: Dev VM 8GB（VS Code Server + Cline、オフラインテスト）/ Prod VM `ps-prod-backend` 4GB 固定 RAM（Ubuntu 24.04 minimized、`redis`+`api`+`worker`+`cloudflared`、`origin/main` pull のみ）。backend は 4GB に収める前提で `backend/.env` は Prod VM 上でローカル管理。
`backend/docker-compose.yml` に安定化設定（3 サービス `restart: unless-stopped`、mem_limit redis 192m / api 512m / worker 1536m、JSON ログ 10m×3）。`scripts/deploy-prod.sh` 新規（`.env` 存在チェックで中断 → `git pull --ff-only origin main` → `docker compose up --build -d` → health 200 待ち → `compose ps`）。

## Verified 2026-12-02
`docker compose config --quiet`（backend、隔離コピーで `.env` 非接触）OK → render は redis 192m / api 512m / worker 1536m、全サービス `json-file` 10m×3 + `restart: unless-stopped`。`bash -n scripts/deploy-prod.sh` OK。直近 frontend: `npm test` 4 passed / `npm run build` exit 0（2026-12-01）。

## Next
1) Prod VM で `backend/.env` を手動作成し `scripts/deploy-prod.sh` を 1 回実行（`chmod +x` は運用者側）、実測 RAM 収支を確認。
2) Step 6 Cloudflare Tunnel E2E → その後コンテナ harden（non-root / read-only / ネットワーク既定変更）。
3) Step 5 残: AVX2 ホストで `wrangler pages dev dist` の実スキャン E2E、仕様差分（`turnstile_token` 名、poll 2s/90s、段階ステップ UI、T1 ロックプレビュー）。
4) 準拠法・管轄・連絡先は事業実態に合わせて要確認。`@astrojs/cloudflare` は未使用依存。

