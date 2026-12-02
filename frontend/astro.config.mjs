// @ts-check
import { defineConfig } from 'astro/config';
import tailwind from '@astrojs/tailwind';

/**
 * Static-first Astro build for Cloudflare Pages.
 *
 * The BFF lives in `functions/api/*` (Pages Functions), not in the Astro SSR worker:
 * Cloudflare Pages cannot serve both `functions/` and an advanced-mode `_worker.js`,
 * so the pages stay fully prerendered and only `/api/*` runs on the Workers runtime.
 * Keeping the pages static means an on-demand route must switch to
 * `export const prerender = false` plus an adapter — see the note below.
 *
 * No Astro adapter is mounted. `output: "static"` prerenders every page, and the
 * only runtime code (`functions/api/*`) is executed by Cloudflare Pages itself, so
 * the adapter contributes nothing to this deployment. `@astrojs/cloudflare` v14
 * also dropped the old `platformProxy: { enabled: false }` switch: it now wires
 * local bindings through the Cloudflare Vite plugin, which starts the native
 * `workerd` binary (AVX2-only) and aborted `astro dev` with
 * `Illegal instruction (core dumped)` on this host. Leaving the integration out of
 * the config removes `workerd` from both `dev` and `build`, while the deploy stays a
 * plain static artifact plus `functions/`. Mount it again — and use
 * `npm run cf:dev` (`wrangler pages dev dist`) for the real Workers runtime — only
 * when an on-demand route actually needs bindings.
 *
 * Tailwind is v3 through `@astrojs/tailwind` (pure-JS PostCSS). Tailwind v4 pulls in
 * `@tailwindcss/oxide` / `lightningcss` native binaries that assume AVX2, so v3 is
 * the portable choice for this host. `applyBaseStyles: false` because
 * `src/styles/global.css` owns the `@tailwind` directives.
 */
export default defineConfig({
  site: 'https://passive-scan.pages.dev',
  output: 'static',
  integrations: [tailwind({ applyBaseStyles: false })],
  devToolbar: { enabled: false },
});
