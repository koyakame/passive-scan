/**
 * `GET /api/health` — edge liveness plus origin reachability via the Tunnel.
 *
 * The origin answers `/api/v1/health` (namespaced) and `/healthz` (the Tunnel
 * and container probe). Probes are tried in that order so the endpoint keeps
 * working before and after the namespace lands; both are public, so no
 * `X-Internal-Secret` is sent. The 20-check engine is never touched here.
 */

import {
  apiError,
  isRecord,
  json,
  originBase,
  originFetch,
  readJson,
  type Env,
} from "../_shared";

const PROBE_PATHS = ["/api/v1/health", "/healthz"] as const;

interface ProbeFailure {
  path: string;
  status: number | null;
}

export const onRequestGet: PagesFunction<Env> = async ({ env }) => {
  if (!originBase(env)) {
    // Not a 500: a missing Tunnel URL is a deployment gap, reported as degraded.
    return apiError(503, "ORIGIN_NOT_CONFIGURED", "BACKEND_ORIGIN is not set on the edge");
  }

  const failures: ProbeFailure[] = [];
  for (const path of PROBE_PATHS) {
    const response = await originFetch(env, path, { method: "GET" }, { auth: false });
    if (response === null) {
      failures.push({ path, status: null });
      continue;
    }
    if (!response.ok) {
      failures.push({ path, status: response.status });
      continue;
    }
    const detail = await readJson(response);
    return json({
      status: "ok",
      edge: "ok",
      origin: {
        ok: true,
        path,
        version: typeof detail?.version === "string" ? detail.version : null,
        app_env: typeof detail?.app_env === "string" ? detail.app_env : null,
        capabilities: isRecord(detail?.capabilities) ? detail.capabilities : null,
      },
    });
  }

  return json(
    {
      status: "degraded",
      edge: "ok",
      origin: { ok: false, path: null, version: null, app_env: null, capabilities: null, probes: failures },
    },
    503,
  );
};

export const onRequest: PagesFunction<Env> = async (context) =>
  context.request.method === "GET"
    ? onRequestGet(context)
    : apiError(405, "METHOD_NOT_ALLOWED", "use GET");
