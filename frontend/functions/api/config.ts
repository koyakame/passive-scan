/**
 * `GET /api/config` — the only runtime configuration the browser needs.
 *
 * Public values only: the Turnstile **site** key (safe to expose), the locale
 * list, the T0 cache TTL and the polling hints. The Turnstile secret, the
 * internal API secret and the origin URL never appear in this payload.
 */

import {
  apiError,
  CACHE_TTL_SECONDS,
  DEFAULT_LOCALE,
  json,
  LOCALES,
  SCAN_POLL_INTERVAL_MS,
  SCAN_POLL_TIMEOUT_MS,
  T0_TIER,
  turnstileBypass,
  type Env,
} from "../_shared";

export const onRequestGet: PagesFunction<Env> = async ({ env }) => {
  const site = (env.SITE_URL ?? env.PUBLIC_SITE_URL ?? "").trim().replace(/\/+$/, "");
  const siteKey = (env.PUBLIC_TURNSTILE_SITE_KEY ?? env.TURNSTILE_SITE_KEY ?? "").trim();
  const bypass = turnstileBypass(env);

  return json({
    site_url: site,
    turnstile: {
      site_key: siteKey,
      // Without bypass the widget is mandatory: the server fails closed anyway.
      required: !bypass,
      bypass,
    },
    scan: {
      tier: T0_TIER,
      locales: LOCALES,
      default_locale: DEFAULT_LOCALE,
      cache_ttl_seconds: CACHE_TTL_SECONDS,
      poll_interval_ms: SCAN_POLL_INTERVAL_MS,
      poll_timeout_ms: SCAN_POLL_TIMEOUT_MS,
    },
  });
};

export const onRequest: PagesFunction<Env> = async (context) =>
  context.request.method === "GET"
    ? onRequestGet(context)
    : apiError(405, "METHOD_NOT_ALLOWED", "use GET");
