/**
 * Root Pages middleware: canonicalises locale URLs before the static asset is
 * served.
 *
 * The site is prerendered once per locale (`/` = en, `/zh-HK`, `/ja`), so a
 * locale can never be chosen per request. Two conveniences are still worth a
 * redirect:
 *
 * - `/en/*` collapses onto the unprefixed canonical route (`/en/privacy/` ->
 *   `/privacy/`), so English has exactly one URL and the hreflang set stays
 *   consistent.
 * - `?lang=<tag>` (`/privacy/?lang=ja`) resolves to that locale's path and is
 *   stripped from the resulting URL, so a shared link never keeps a stale
 *   parameter that would fight the path prefix.
 *
 * Only navigational requests are touched: `/api/*`, non-GET/HEAD methods and
 * asset URLs (last segment containing a dot) fall through to `next()`. No
 * cookie or `localStorage` is involved, so caching and crawl behaviour stay
 * predictable.
 */

import { DEFAULT_LOCALE, LOCALES, type Env, type Locale } from "./_shared";

const PREFIX = /^\/(en|zh-HK|ja)(?=\/|$)/;

/** `/en/privacy/` -> `/privacy/`; also drops the locale prefix of a neutral path. */
function stripPrefix(pathname: string): string {
  const stripped = pathname.replace(PREFIX, "");
  return stripped.startsWith("/") ? stripped : `/${stripped}`;
}

/** Canonical path for a locale-neutral path (`"/privacy"` + `ja` -> `/ja/privacy`). */
function localizedPath(neutralPath: string, locale: Locale): string {
  if (locale === DEFAULT_LOCALE) return neutralPath;
  return neutralPath === "/" ? `/${locale}/` : `/${locale}${neutralPath}`;
}

/** `zh-hk` / `ZH-HK` -> `zh-HK`; unknown tags are ignored. */
function normalizeLocale(raw: string | null): Locale | null {
  if (!raw) return null;
  const lower = raw.trim().toLowerCase();
  return LOCALES.find((tag) => tag.toLowerCase() === lower) ?? null;
}

function isNavigation(request: Request, pathname: string): boolean {
  if (request.method !== "GET" && request.method !== "HEAD") return false;
  if (pathname.startsWith("/api/")) return false;
  const last = pathname.slice(pathname.lastIndexOf("/") + 1);
  return !last.includes(".");
}

export const onRequest: PagesFunction<Env> = async (context) => {
  const { request, next } = context;
  const url = new URL(request.url);
  const { pathname } = url;

  if (!isNavigation(request, pathname)) return next();

  const prefixed = PREFIX.exec(pathname)?.[1] as Locale | undefined;
  const requested = normalizeLocale(url.searchParams.get("lang"));

  // `/en/*` is not a canonical route; `?lang=` wins when both are present.
  const target = requested ?? (prefixed === DEFAULT_LOCALE ? DEFAULT_LOCALE : null);

  if (target === null) {
    // A stale `?lang=` on an already-canonical URL is still cleaned up.
    if (url.searchParams.has("lang")) {
      url.searchParams.delete("lang");
      return Response.redirect(url.toString(), 302);
    }
    return next();
  }

  const nextPath = localizedPath(stripPrefix(pathname), target);
  url.pathname = nextPath;
  url.searchParams.delete("lang");
  if (nextPath === pathname && !request.url.includes("lang=")) return next();

  return Response.redirect(url.toString(), 302);
};
