/**
 * `GET /api/report/:id` — T1 full report behind the edge unlock gate.
 *
 * Authorization contract (architecture §9): the origin stores the complete,
 * unmasked `ScanResult`; the **edge** is the only component that decides who may
 * read it. Access is granted in exactly two ways:
 *
 * - `id === "sample"`: the public marketing preview. It resolves to the pinned
 *   `example.com` fixture on the origin, so no customer scan can ever leak.
 * - a real scan UUID whose unlock token (`t1_unlock:<id>` in KV) matches the
 *   token supplied as `X-T1-Unlock-Token` or `?token=`. In preview only, the
 *   shared `T1_DEV_UNLOCK_TOKEN` also matches (never set it in production).
 *
 * Everything else is `403 REPORT_LOCKED`: the request never reaches the origin,
 * so a sealed report cannot be probed. The T0 mask (`applyTierMask`) is not
 * touched here — a report is served as the origin rendered it for T1, and the
 * response is `no-store`, so an unlocked document is never written to KV.
 */

import {
  apiError,
  isRecord,
  isReportId,
  isSampleReportId,
  isUnlocked,
  json,
  LOCALES,
  originBase,
  originFetch,
  parseLocale,
  readJson,
  REPORT_TIER,
  unlockTokenOf,
  type Env,
  type JsonObject,
  type Locale,
} from "../../_shared";

const FALLBACK_REPORT_CODE = "REPORT_UNAVAILABLE";

/**
 * Map an origin rejection to the BFF. A 401 means the edge credential is wrong —
 * a deployment fault, never the visitor's — so it becomes a 502.
 */
function originFailure(response: Response, payload: JsonObject | null): Response {
  if (response.status === 401) {
    return apiError(502, "ORIGIN_UNAUTHORIZED", "the edge credential was rejected by the scan service");
  }
  const detail = isRecord(payload?.detail) ? payload.detail : null;
  const errorCode = typeof detail?.error_code === "string" ? detail.error_code : FALLBACK_REPORT_CODE;
  const message =
    typeof detail?.message === "string" ? detail.message : "the report service rejected the request";
  const status = response.status >= 400 && response.status < 500 ? response.status : 502;
  return apiError(status, errorCode, message);
}

/** The envelope the report page consumes: `ScanResponse` shape, T1, unmasked. */
function present(document: JsonObject, scanId: string, locale: Locale): Response {
  const jobId = typeof document.job_id === "string" ? document.job_id : scanId;
  return json({
    job_id: jobId,
    status: "completed",
    domain: typeof document.domain === "string" ? document.domain : null,
    locale,
    tier: REPORT_TIER,
    cached: false,
    unlocked: true,
    error_code: null,
    result: document,
  });
}

export const onRequestGet: PagesFunction<Env> = async ({ request, env, params }) => {
  const rawId = typeof params.id === "string" ? params.id : (params.id ?? [])[0] ?? "";
  const scanId = rawId.trim();
  if (!isReportId(scanId)) {
    return apiError(400, "INVALID_REPORT_ID", "report id must be `sample` or a scan id (UUID)");
  }

  const locale = parseLocale(new URL(request.url).searchParams.get("locale"));
  if (!locale) {
    return apiError(400, "INVALID_LOCALE", `locale must be one of ${LOCALES.join(", ")}`);
  }

  // A sealed report is rejected before any upstream call: the origin stays a
  // pure reader and cannot be used as an existence oracle.
  if (!isSampleReportId(scanId) && !(await isUnlocked(env, scanId, unlockTokenOf(request)))) {
    return apiError(
      403,
      "REPORT_LOCKED",
      "this report is not unlocked; use the unlock link issued with the purchase",
    );
  }

  if (!originBase(env)) {
    return apiError(503, "ORIGIN_NOT_CONFIGURED", "BACKEND_ORIGIN is not set on the edge");
  }

  const response = await originFetch(
    env,
    `/api/v1/reports/${encodeURIComponent(scanId)}?locale=${encodeURIComponent(locale)}`,
    { method: "GET" },
  );
  if (response === null) {
    return apiError(502, "ORIGIN_UNAVAILABLE", "the scan service is unreachable");
  }
  const payload = await readJson(response);
  if (!response.ok) return originFailure(response, payload);
  if (!payload) {
    return apiError(502, FALLBACK_REPORT_CODE, "the scan service returned a malformed report");
  }

  return present(payload, scanId, locale);
};

export const onRequest: PagesFunction<Env> = async (context) =>
  context.request.method === "GET"
    ? onRequestGet(context)
    : apiError(405, "METHOD_NOT_ALLOWED", "use GET");
