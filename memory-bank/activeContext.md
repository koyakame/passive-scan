# Active Context — Passive Scan (PS)

## Done 2026-12-02 (locale routing rework)
Default locale is `en`: pages emit `/` (en), `/zh-HK/`, `/ja/` — 9 prerendered pages, no `/en/`. `functions/_middleware.ts` 302s `/en/*` to the unprefixed canonical path and resolves `?lang=en|zh-HK|ja` (param stripped, unknown tags ignored); `/api/*`, non-GET/HEAD and asset paths pass through. Header switcher is now a native `<select>` (order en → zh-HK → ja, current page per locale, keyboard/screen-reader usable, no `localStorage`). `LOCALES` / `DEFAULT_LOCALE` aligned in `src/i18n/ui.ts` and `functions/_shared.ts`.

## Verified 2026-12-02
`npm run build` 9 pages exit 0 — `dist/index.html` lang=en, `/ja/` lang=ja, `/zh-HK/` lang=zh-HK, canonicals `/` and `/ja/`, select options en/zh-HK/ja with `selected` on the active tag. `npm test` 4 passed (cache-hit fixture key moved to `scan:t0:example.com:en`).

## Next
1) Prod VM で `backend/.env` 作成 → `scripts/deploy-prod.sh` 1 回実行、RAM 実測。
2) Step 6 Cloudflare Tunnel E2E → コンテナ harden。`wrangler pages dev dist` で middleware の 302 を実機確認。
3) Step 5 残: AVX2 ホストで実スキャン E2E。準拠法・管轄・連絡先は事業実態に合わせ要確認。

