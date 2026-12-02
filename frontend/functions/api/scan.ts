/**
 * `POST /api/scan` — Turnstile → KV cache → signed origin enqueue.
 * `GET  /api/scan?job_id=…` — poll the origin, mask for T0, cache on completion.
 *
 * Routing note: the job id travels in the query string instead of a path
 * segment, because Pages Functions cannot host both `api/scan.ts` and an
 * `api/scan/[job_id].ts` directory next to it.
 *
 * Cache policy (architecture §4.1/§9): KV stores the **unmasked** origin
 * document under `scan:t0:<domain>:<locale>` for 24h; masking is applied per
 * response, so a later T1 upgrade reuses the same entry without a rescan.
 */

import {
  apiError,
  applyTierMask,
  cachedJobId,
  cacheKey,
  clientIp,
  isRecord,
  json,
  normalizeDomain,
  originBase,
  originFetch,
  parseLocale,
  rateLimited,
  readCachedScan,
  readJson,
  readJsonObject,
  readRateLimit,
  recordRateLimitHit,
  stringField,
  T0_TIER,
  verifyTurnstile,
  writeCachedScan,
  LOCALES,
  type Env,
  type JsonObject,
  type Locale,
} from "../_shared";

const JOB_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_DOMAIN_INPUT = 2048;
const MAX_TURNSTILE_TOKEN = 4096;

/**
 * Map an origin rejection to the BFF. A 401 means the edge credential is wrong
 * — a deployment fault, never the visitor's — so it becomes a 502.
 */
function originFailure(
  response: Response,
  payload: JsonObject | null,
  fallbackCode: string,
): Response {
  if (response.status === 401) {
    return apiError(502, "ORIGIN_UNAUTHORIZED", "the edge credential was rejected by the scan service");
  }
  const detail = isRecord(payload?.detail) ? payload.detail : null;
  const errorCode = typeof detail?.error_code === "string" ? detail.error_code : fallbackCode;
  const message =
    typeof detail?.message === "string" ? detail.message : "the scan service rejected the request";
  const status = response.status >= 400 && response.status < 500 ? response.status : 502;
  return apiError(status, errorCode, message);
}

/** Public view of a stored result: T0 evidence redacted, everything else intact. */
function present(
  payload: JsonObject | null,
  jobId: string,
  locale: Locale,
  cached: boolean,
): Response {
  const result = isRecord(payload?.result) ? payload.result : null;
  return json(
    {
      job_id: jobId,
      status: typeof payload?.status === "string" ? payload.status : "queued",
      domain: typeof payload?.domain === "string" ? payload.domain : null,
      locale,
      tier: T0_TIER,
      cached,
      error_code: typeof payload?.error_code === "string" ? payload.error_code : null,
      result: result ? applyTierMask(result) : null,
    },
    200,
  );
}

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  const body = await readJsonObject(request);
  if (!body) {
    return apiError(400, "INVALID_REQUEST", "expected a JSON object body");
  }

  const domain = normalizeDomain(stringField(body, "domain", MAX_DOMAIN_INPUT) ?? "");
  if (!domain) {
    return apiError(400, "INVALID_DOMAIN", "enter a hostname such as example.com");
  }

  const locale = parseLocale(stringField(body, "locale", 16));
  if (!locale) {
    return apiError(400, "INVALID_LOCALE", `locale must be one of ${LOCALES.join(", ")}`);
  }

  const token = stringField(body, "turnstile_token", MAX_TURNSTILE_TOKEN) ?? "";
  const verified = await verifyTurnstile(env, token, clientIp(request));
  if (!verified.ok) {
    return apiError(403, "TURNSTILE_FAILED", "human verification failed; reload the page and retry");
  }

  if (!originBase(env)) {
    return apiError(503, "ORIGIN_NOT_CONFIGURED", "BACKEND_ORIGIN is not set on the edge");
  }

  const key = cacheKey(domain, locale);
  const cachedDocument = await readCachedScan(env, key);
  if (cachedDocument) {
    const jobId = cachedJobId(cachedDocument) ?? "";
    return present(
      { status: "completed", job_id: jobId, domain, result: cachedDocument },
      jobId,
      locale,
      true,
    );
  }

  // Architecture §4.1 step 2: a cache hit above is free, so only a scan that
  // would actually reach the origin is checked and counted against the IP quota.
  const ip = clientIp(request);
  const quota = await readRateLimit(env, ip);
  if (quota && quota.remaining === 0) {
    return rateLimited(quota);
  }

  const response = await originFetch(env, "/api/v1/scans", {
    method: "POST",
    body: JSON.stringify({ domain, tier: T0_TIER, tenant_id: "default", locale }),
  });
  if (response === null) {
    return apiError(502, "ORIGIN_UNAVAILABLE", "the scan service is unreachable");
  }
  const payload = await readJson(response);
  if (!response.ok) {
    return originFailure(response, payload, "SCAN_QUEUE_FAILED");
  }
  const jobId = typeof payload?.job_id === "string" ? payload.job_id : "";
  if (!JOB_ID_PATTERN.test(jobId)) {
    return apiError(502, "SCAN_QUEUE_FAILED", "the scan service returned no job id");
  }

  // One KV write per started scan (free tier: 1k writes/day). Counting after a
  // successful enqueue keeps a rejected or timed-out origin call from spending
  // the visitor's quota.
  await recordRateLimitHit(env, ip);

  return json(
    {
      job_id: jobId,
      status: typeof payload?.status === "string" ? payload.status : "queued",
      domain: typeof payload?.domain === "string" ? payload.domain : domain,
      locale,
      tier: T0_TIER,
      cached: false,
      poll_url: `/api/scan?job_id=${encodeURIComponent(jobId)}&locale=${encodeURIComponent(locale)}`,
    },
    202,
  );
};

export const onRequestGet: PagesFunction<Env> = async ({ request, env }) => {
  const url = new URL(request.url);
  const jobId = (url.searchParams.get("job_id") ?? "").trim();
  if (!JOB_ID_PATTERN.test(jobId)) {
    return apiError(400, "INVALID_JOB_ID", "job_id must be a UUID");
  }

  const locale = parseLocale(url.searchParams.get("locale"));
  if (!locale) {
    return apiError(400, "INVALID_LOCALE", `locale must be one of ${LOCALES.join(", ")}`);
  }

  if (!originBase(env)) {
    return apiError(503, "ORIGIN_NOT_CONFIGURED", "BACKEND_ORIGIN is not set on the edge");
  }

  const response = await originFetch(
    env,
    `/api/v1/scans/${encodeURIComponent(jobId)}?locale=${encodeURIComponent(locale)}`,
    { method: "GET" },
  );
  if (response === null) {
    return apiError(502, "ORIGIN_UNAVAILABLE", "the scan service is unreachable");
  }
  const payload = await readJson(response);
  if (!response.ok) {
    return originFailure(response, payload, "SCAN_LOOKUP_FAILED");
  }

  // Cache once, only after the job is terminal: KV writes are the scarce quota.
  const result = isRecord(payload?.result) ? payload.result : null;
  if (payload?.status === "completed" && result) {
    const domain = normalizeDomain(typeof result.domain === "string" ? result.domain : "");
    if (domain) {
      const key = cacheKey(domain, locale);
      if (!(await readCachedScan(env, key))) {
        await writeCachedScan(env, key, result);
      }
    }
  }

  return present(payload, jobId, locale, false);
};

export const onRequest: PagesFunction<Env> = async (context) => {
  switch (context.request.method) {
    case "POST":
      return onRequestPost(context);
    case "GET":
      return onRequestGet(context);
    default:
      return apiError(405, "METHOD_NOT_ALLOWED", "use GET or POST");
  }
};
