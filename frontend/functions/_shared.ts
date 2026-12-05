/**
 * Shared runtime helpers for the Pages Functions BFF (`functions/api/*`).
 *
 * The leading underscore keeps this file out of the Pages router: it is only
 * imported by `/api/health`, `/api/config` and `/api/scan`.
 *
 * Secrets live in `env` only. Nothing here echoes one back: the responses carry
 * public values (Turnstile *site* key, cache TTL) exclusively.
 */

export const LOCALES = ["en", "zh-HK", "ja"] as const;
export type Locale = (typeof LOCALES)[number];
export const DEFAULT_LOCALE: Locale = "en";

/** T0 is the only tier the free frontend may request (architecture §3). */
export const T0_TIER = "T0";

/** 24h result cache, written once per completed job (architecture §4.1/§10). */
export const CACHE_TTL_SECONDS = 86_400;
export const CACHE_KEY_PREFIX = "scan:t0";

/** Bound every upstream call so a hung origin never holds the request open. */
export const UPSTREAM_TIMEOUT_MS = 5_000;

/** Turnstile server-side verification endpoint. */
export const TURNSTILE_VERIFY_URL =
  "https://challenges.cloudflare.com/turnstile/v0/siteverify";

/** Browser polling hints exposed by `/api/config`. */
export const SCAN_POLL_INTERVAL_MS = 2_000;
export const SCAN_POLL_TIMEOUT_MS = 90_000;

/**
 * Fixed-window scan quota per client IP (architecture §4.1 step 2).
 *
 * KV writes are the scarce resource, so only **started** scans are counted:
 * cache hits and polling reads never touch the counter.
 */
export const RATE_LIMIT_WINDOW_SECONDS = 3_600;
export const RATE_LIMIT_MAX_SCANS = 5;
export const RATE_LIMIT_KEY_PREFIX = "rl:t0";

/** Bindings and secrets available to the Functions runtime. */
export interface Env {
  SCAN_CACHE: KVNamespace;
  /** Origin base URL through the Tunnel (`wrangler.toml`/`.dev.vars`). */
  BACKEND_ORIGIN?: string;
  /** Alias kept for `frontend/.env.example`; `BACKEND_ORIGIN` wins. */
  BACKEND_TUNNEL_URL?: string;
  INTERNAL_API_SECRET?: string;
  TURNSTILE_SECRET_KEY?: string;
  /** Local development only: `"true"` skips the Turnstile handshake. */
  TURNSTILE_BYPASS?: string;
  SITE_URL?: string;
  PUBLIC_SITE_URL?: string;
  PUBLIC_TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SITE_KEY?: string;
  /**
   * Preview / local development only: one shared token that unlocks any real
   * report. When set it makes every scan readable, so it must NEVER be added to
   * the production Pages secrets.
   */
  T1_DEV_UNLOCK_TOKEN?: string;
}

export type JsonObject = Record<string, unknown>;

const SECURITY_HEADERS: Record<string, string> = {
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
};

/** JSON response with the BFF's default hardening headers. */
export function json(
  payload: unknown,
  status = 200,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...SECURITY_HEADERS, ...headers },
  });
}

/** Uniform error envelope — the same `{error_code, message}` shape as the origin. */
export function apiError(
  status: number,
  errorCode: string,
  message: string,
  headers: Record<string, string> = {},
): Response {
  return json({ error_code: errorCode, message }, status, headers);
}

export function isRecord(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Trimmed string field of a JSON body, or `null` when absent/too long. */
export function stringField(body: JsonObject, name: string, maxLength: number): string | null {
  const value = body[name];
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed && trimmed.length <= maxLength ? trimmed : null;
}

/** Parse a JSON object body; `null` for a malformed or non-JSON payload. */
export async function readJsonObject(request: Request): Promise<JsonObject | null> {
  if (!(request.headers.get("content-type") ?? "").toLowerCase().includes("application/json")) {
    return null;
  }
  try {
    const parsed: unknown = await request.json();
    return isRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/** Parse a JSON object response body; `null` when the body is not JSON. */
export async function readJson(response: Response): Promise<JsonObject | null> {
  try {
    const parsed: unknown = await response.json();
    return isRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/** Configured origin base URL without a trailing slash, or `null`. */
export function originBase(env: Env): string | null {
  const raw = (env.BACKEND_ORIGIN ?? env.BACKEND_TUNNEL_URL ?? "").trim();
  return raw ? raw.replace(/\/+$/, "") : null;
}

export interface OriginFetchOptions {
  /** Attach `X-Internal-Secret`. Public probes (`/healthz`) opt out. */
  auth?: boolean;
}

/**
 * Call the origin behind the Tunnel. Returns `null` when the origin is not
 * configured or unreachable, so callers map it to a single 502.
 */
export async function originFetch(
  env: Env,
  path: string,
  init: RequestInit = {},
  options: OriginFetchOptions = {},
): Promise<Response | null> {
  const base = originBase(env);
  if (!base) return null;

  const headers = new Headers(init.headers);
  headers.set("accept", "application/json");
  if (options.auth !== false && env.INTERNAL_API_SECRET) {
    headers.set("X-Internal-Secret", env.INTERNAL_API_SECRET);
  }
  if (init.body !== undefined) headers.set("content-type", "application/json");

  try {
    return await fetch(`${base}${path}`, {
      ...init,
      headers,
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
  } catch {
    // Timeout, DNS failure or a closed Tunnel: degrade, never throw.
    return null;
  }
}

const IPV4_LITERAL = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD_LABEL = /^[a-z]{2,63}$/;

/**
 * Normalize user input to the shared `domain` contract (lowercase hostname, no
 * scheme/path/port/trailing dot). Returns `null` for IP literals, `localhost`,
 * and anything that is not a registrable-looking hostname.
 */
export function normalizeDomain(raw: string): string | null {
  let value = raw.trim().toLowerCase();
  if (!value) return null;
  value = value.replace(/^[a-z][a-z0-9+.-]*:\/\//, ""); // scheme
  value = value.replace(/^[^@/]*@/, ""); // user info
  value = value.split(/[/?#]/)[0] ?? ""; // path, query, fragment
  value = value.replace(/:\d+$/, ""); // port
  value = value.replace(/\.+$/, ""); // fully-qualified trailing dot(s)
  if (!value || value.length > 253) return null;
  if (IPV4_LITERAL.test(value) || value.includes(":")) return null;
  const labels = value.split(".");
  if (labels.length < 2) return null;
  if (labels.some((label) => !DOMAIN_LABEL.test(label))) return null;
  return TLD_LABEL.test(labels[labels.length - 1] ?? "") ? value : null;
}

/** `undefined`/empty selects the default locale; an unknown tag is rejected. */
export function parseLocale(raw: string | null | undefined): Locale | null {
  if (raw == null || raw.trim() === "") return DEFAULT_LOCALE;
  const value = raw.trim();
  return (LOCALES as readonly string[]).includes(value) ? (value as Locale) : null;
}

export function cacheKey(domain: string, locale: Locale): string {
  return `${CACHE_KEY_PREFIX}:${domain}:${locale}`;
}

/**
 * Read a cached scan document. The value is the **unmasked** origin result
 * (architecture §9): masking happens per response, so a T1 upgrade needs no
 * rescan. A corrupted entry reads as a miss and is rewritten on completion.
 */
export async function readCachedScan(env: Env, key: string): Promise<JsonObject | null> {
  try {
    const raw = await env.SCAN_CACHE.get(key);
    if (!raw) return null;
    const parsed: unknown = JSON.parse(raw);
    return isRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/** Single KV write per completed job; quota exhaustion never breaks the reply. */
export async function writeCachedScan(env: Env, key: string, document: JsonObject): Promise<void> {
  try {
    await env.SCAN_CACHE.put(key, JSON.stringify(document), {
      expirationTtl: CACHE_TTL_SECONDS,
    });
  } catch {
    // KV free tier: 1k writes/day. A failed write only costs a later rescan.
  }
}

export const MASKED_EVIDENCE: JsonObject = { redacted: true };

/**
 * T0-safe projection of one check's evidence.
 *
 * The concrete public observations (`evidence.public`, produced by the origin)
 * survive the T0 mask so the free report can show them beneath each finding;
 * everything technical is dropped. `null` when the check carries no public
 * projection, in which case the plain `{redacted: true}` placeholder is used.
 */
function publicEvidenceOf(evidence: unknown): JsonObject | null {
  if (!isRecord(evidence)) return null;
  const observations = evidence.public;
  return Array.isArray(observations) && observations.length > 0
    ? { redacted: true, public: observations }
    : null;
}

/**
 * Presentation-layer tier masking, mirroring `backend/app/scoring/masker.py`:
 * T0 sees the public observations (or `{"redacted": true}`) instead of the full
 * evidence, while `result.public_evidence` is carried through untouched. The
 * stored document is never mutated and never re-scanned (architecture §9).
 */
export function applyTierMask(result: JsonObject): JsonObject {
  if (result.tier !== T0_TIER) return result;
  const checks = Array.isArray(result.checks) ? result.checks : [];
  return {
    ...result,
    checks: checks.map((check) => {
      const entry = isRecord(check) ? check : {};
      return {
        ...entry,
        evidence: publicEvidenceOf(entry.evidence) ?? { ...MASKED_EVIDENCE },
        masked: true,
      };
    }),
  };
}

/** `"true"` only in `.dev.vars`; production keeps the Turnstile handshake on. */
export function turnstileBypass(env: Env): boolean {
  return (env.TURNSTILE_BYPASS ?? "").trim().toLowerCase() === "true";
}

/** Cloudflare-populated client IP. Used for Turnstile only — never logged. */
export function clientIp(request: Request): string | null {
  const value = (request.headers.get("CF-Connecting-IP") ?? "").trim();
  return value || null;
}

/** Snapshot of a visitor's quota in the current fixed window. */
export interface RateLimitState {
  /** Scans allowed per window. */
  limit: number;
  /** Scans already counted in the current window. */
  used: number;
  remaining: number;
  /** Seconds until the window rolls over — the `Retry-After` value. */
  retryAfterSeconds: number;
}

const TEXT_ENCODER = new TextEncoder();

/** Start of the current window plus its remaining lifetime. */
function rateWindow(now: number): { start: number; retryAfterSeconds: number } {
  const seconds = Math.floor(now / 1000);
  const start = Math.floor(seconds / RATE_LIMIT_WINDOW_SECONDS) * RATE_LIMIT_WINDOW_SECONDS;
  return {
    start,
    retryAfterSeconds: Math.max(start + RATE_LIMIT_WINDOW_SECONDS - seconds, 1),
  };
}

/**
 * Pseudo-anonymous counter key: `rl:t0:<window>:<sha256(ip|window)[:32]>`.
 *
 * The address itself is never written to KV, and the window acts as a rotating
 * salt so digests from different windows are not comparable (architecture §9:
 * no PII at rest). The window is also part of the key so the entry expires on
 * its own and no delete (another write) is ever needed.
 */
async function rateLimitKey(ip: string, windowStart: number): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    TEXT_ENCODER.encode(`${ip}|${windowStart}`),
  );
  const hex = Array.from(new Uint8Array(digest), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
  return `${RATE_LIMIT_KEY_PREFIX}:${windowStart}:${hex.slice(0, 32)}`;
}

/** Counter value of a KV entry; anything unparsable reads as zero. */
function parseCount(raw: string | null): number {
  if (!raw) return 0;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
}

/**
 * Read the caller's quota without spending a KV write.
 *
 * Returns `null` when there is no client IP (local `astro dev`) or the KV read
 * fails: the check fails **open** because Turnstile already gates every POST,
 * and an outage must not take the whole scan form down.
 */
export async function readRateLimit(
  env: Env,
  ip: string | null,
  now: number = Date.now(),
): Promise<RateLimitState | null> {
  if (!ip) return null;
  const { start, retryAfterSeconds } = rateWindow(now);
  try {
    const used = parseCount(await env.SCAN_CACHE.get(await rateLimitKey(ip, start)));
    return {
      limit: RATE_LIMIT_MAX_SCANS,
      used,
      remaining: Math.max(RATE_LIMIT_MAX_SCANS - used, 0),
      retryAfterSeconds,
    };
  } catch {
    return null;
  }
}

/**
 * Count one **started** scan. Call this only after the origin accepted the job,
 * so a queue rejection or a KV outage never silently burns a visitor's quota.
 *
 * KV has no atomic increment and is eventually consistent, so the counter is
 * best effort: a burst of parallel requests can overshoot by a few units. That
 * is acceptable for abuse mitigation and keeps the daily write quota intact.
 */
export async function recordRateLimitHit(
  env: Env,
  ip: string | null,
  now: number = Date.now(),
): Promise<void> {
  if (!ip) return;
  const { start, retryAfterSeconds } = rateWindow(now);
  try {
    const key = await rateLimitKey(ip, start);
    const used = parseCount(await env.SCAN_CACHE.get(key));
    await env.SCAN_CACHE.put(key, String(used + 1), {
      // KV's floor is 60s; the window is at most one hour.
      expirationTtl: Math.max(retryAfterSeconds + 60, 60),
    });
  } catch {
    // Best effort: a failed write only loosens the quota for this window.
  }
}

/** 429 reply with `Retry-After` — the reset time is the window rollover. */
export function rateLimited(state: RateLimitState): Response {
  return apiError(
    429,
    "RATE_LIMITED",
    "too many scans were started from this network; please try again later",
    { "retry-after": String(state.retryAfterSeconds) },
  );
}

export interface TurnstileOutcome {
  ok: boolean;
  errorCodes: string[];
}

/**
 * Server-side Turnstile verification. Fails closed: a missing secret or an
 * unreachable verifier rejects the request instead of letting it through.
 */
export async function verifyTurnstile(
  env: Env,
  token: string,
  remoteIp: string | null,
): Promise<TurnstileOutcome> {
  if (turnstileBypass(env)) return { ok: true, errorCodes: [] };

  const secret = (env.TURNSTILE_SECRET_KEY ?? "").trim();
  if (!secret) return { ok: false, errorCodes: ["missing-secret"] };
  if (!token) return { ok: false, errorCodes: ["missing-input-response"] };

  const form = new FormData();
  form.append("secret", secret);
  form.append("response", token);
  if (remoteIp) form.append("remoteip", remoteIp);

  try {
    const response = await fetch(TURNSTILE_VERIFY_URL, {
      method: "POST",
      body: form,
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
    if (!response.ok) return { ok: false, errorCodes: [`http-${response.status}`] };
    const payload = await readJson(response);
    const success = payload?.success === true;
    const rawCodes = payload?.["error-codes"];
    const errorCodes = Array.isArray(rawCodes) ? rawCodes.map(String) : [];
    return { ok: success, errorCodes };
  } catch {
    return { ok: false, errorCodes: ["verification-unreachable"] };
  }
}

/** `job_id` of a cached document, when it carries one. */
export function cachedJobId(document: JsonObject): string | null {
  return typeof document.job_id === "string" ? document.job_id : null;
}

/* -------------------------------------------------------------------------- */
/* T1 report unlock (architecture §9)                                         */
/* -------------------------------------------------------------------------- */

/** A report is always served in the T1 presentation. */
export const REPORT_TIER = "T1";

/** Public preview id: `GET /api/report/sample` needs no unlock and no job. */
export const SAMPLE_SCAN_ID = "sample";

/** KV key prefix holding the unlock token of one scan (`t1_unlock:<scan_id>`). */
export const T1_UNLOCK_KEY_PREFIX = "t1_unlock";

/** Longest accepted unlock token; the issued value is a random URL-safe string. */
export const MAX_UNLOCK_TOKEN_LENGTH = 256;

const SCAN_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** `sample` or a scan UUID — anything else never reaches the origin. */
export function isReportId(value: string): boolean {
  return value === SAMPLE_SCAN_ID || SCAN_ID_PATTERN.test(value);
}

/** Whether the document is the public preview instead of a customer scan. */
export function isSampleReportId(scanId: string): boolean {
  return scanId === SAMPLE_SCAN_ID;
}

/** KV key of the unlock token issued for `scanId`. */
export function t1UnlockKey(scanId: string): string {
  return `${T1_UNLOCK_KEY_PREFIX}:${scanId}`;
}

/**
 * Unlock token supplied with the request: the `X-T1-Unlock-Token` header (the
 * report page's `fetch`) or the `token` query parameter (a link handed out after
 * purchase). `null` when absent or longer than the accepted maximum.
 */
export function unlockTokenOf(request: Request): string | null {
  const url = new URL(request.url);
  const raw = (request.headers.get("X-T1-Unlock-Token") ?? url.searchParams.get("token") ?? "").trim();
  return raw && raw.length <= MAX_UNLOCK_TOKEN_LENGTH ? raw : null;
}

/**
 * Issued unlock token of `scanId`, or `null` while the report is still sealed.
 * A KV outage reads as "locked": the endpoint fails closed.
 */
export async function readUnlockToken(env: Env, scanId: string): Promise<string | null> {
  try {
    const raw = (await env.SCAN_CACHE.get(t1UnlockKey(scanId))) ?? "";
    const trimmed = raw.trim();
    return trimmed || null;
  } catch {
    return null;
  }
}

const TEXT_ENCODER_UNLOCK = new TextEncoder();

/**
 * Compare two secrets by their SHA-256 digests, so the loop always runs over a
 * constant 32 bytes and no prefix comparison can leak the token's length.
 */
export async function secureEquals(candidate: string, expected: string): Promise<boolean> {
  if (!candidate || !expected) return false;
  const [leftDigest, rightDigest] = await Promise.all([
    crypto.subtle.digest("SHA-256", TEXT_ENCODER_UNLOCK.encode(candidate)),
    crypto.subtle.digest("SHA-256", TEXT_ENCODER_UNLOCK.encode(expected)),
  ]);
  const left = new Uint8Array(leftDigest);
  const right = new Uint8Array(rightDigest);
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= (left[index] ?? 0) ^ (right[index] ?? 0);
  }
  return difference === 0;
}

/**
 * Whether `candidate` unlocks `scanId`.
 *
 * The edge alone decides read access: the token issued for that scan
 * (`t1_unlock:<scan_id>` in KV) must match, or — in preview only — the shared
 * `T1_DEV_UNLOCK_TOKEN`. Nothing else (job id, cache key, domain) is accepted,
 * and the origin is never consulted for the decision.
 */
export async function isUnlocked(env: Env, scanId: string, candidate: string | null): Promise<boolean> {
  if (!candidate) return false;
  const devToken = (env.T1_DEV_UNLOCK_TOKEN ?? "").trim();
  if (devToken && (await secureEquals(candidate, devToken))) return true;
  const issued = await readUnlockToken(env, scanId);
  return issued !== null && (await secureEquals(candidate, issued));
}
