/**
 * Offline unit tests for the T1 report BFF (`functions/api/report/[id].ts`).
 *
 * The unlock gate is the only authorization decision in the product, so it is
 * covered explicitly: the public `sample` preview, a sealed scan and both unlock
 * paths (issued KV token, preview-only `T1_DEV_UNLOCK_TOKEN`). `fetch` and KV are
 * stand-ins, so nothing here touches the network or a Workers runtime.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { Env } from "../functions/_shared";
import { onRequest, onRequestGet } from "../functions/api/report/[id]";

const ORIGIN = "http://origin.test";
const SECRET = "test-internal-secret";
const SCAN_ID = "6f1d9f8a-1d5c-4b6a-9c2e-3f0a1b2c3d4e";
const UNLOCK_TOKEN = "unlock-token-issued-after-purchase";

/** Minimal T1 document: full evidence, populated technical remediation. */
function reportDocument(): Record<string, unknown> {
  return {
    schema_version: "2.1.0",
    job_id: SCAN_ID,
    domain: "example.org",
    tier: "T1",
    tenant_id: "default",
    scanned_at: "2026-01-01T00:00:00Z",
    cached: false,
    locale: "ja",
    rendered: {
      locale: "ja",
      tier: "T1",
      items: [{ check_id: "mail_spf", technical_spec: "v=spf1 include:_spf.example.org -all" }],
      emails: [],
      total_effort_minutes: 15,
      applied_caps: [],
      cap_explanations: [],
    },
    environment: {
      mail_provider: { provider: "Google", evidence: "aspmx.l.google.com" },
      edge: { provider: "Cloudflare", evidence: "104.18.0.1" },
      tls: {
        issuer: "Let's Encrypt",
        evidence: "CN=example.org",
        not_after: "2026-06-01T00:00:00Z",
        days_remaining: 120,
      },
    },
    public_evidence: [],
    summary: {
      raw_score: 72,
      final_score: 72,
      grade: "C",
      applied_caps: [],
      category_scores: {
        mail: { earned: 24, max: 35 },
        web: { earned: 28, max: 40 },
        domain: { earned: 20, max: 25 },
      },
      top_critical_issues: [],
      passed_highlights: [],
    },
    checks: [
      {
        id: "mail_spf",
        category: "mail",
        status: "FAIL",
        points_earned: 0,
        points_max: 10,
        assignee_role: "dns_admin",
        evidence: { records: ["v=spf1 include:_spf.example.org -all"] },
        masked: false,
        duration_ms: 12,
        error: null,
      },
    ],
  };
}

function fakeKv(initial: Record<string, string> = {}) {
  const store = new Map<string, string>(Object.entries(initial));
  const kv = {
    async get(key: string): Promise<string | null> {
      return store.get(key) ?? null;
    },
    async put(key: string, value: string): Promise<void> {
      store.set(key, value);
    },
  };
  return { kv: kv as unknown as KVNamespace, store };
}

function makeEnv(kv: KVNamespace, overrides: Partial<Env> = {}): Env {
  return {
    SCAN_CACHE: kv,
    BACKEND_ORIGIN: ORIGIN,
    INTERNAL_API_SECRET: SECRET,
    ...overrides,
  };
}

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "content-type": "application/json" },
  });
}

type ReportContext = Parameters<typeof onRequestGet>[0];

function context(request: Request, env: Env, id: string): ReportContext {
  return {
    request,
    env,
    params: { id },
    next: () => Promise.resolve(new Response(null, { status: 404 })),
    waitUntil: () => undefined,
  };
}

function getReport(id: string, query = "locale=ja", headers: Record<string, string> = {}): Request {
  return new Request(`https://edge.test/api/report/${id}?${query}`, { method: "GET", headers });
}

let fetchMock: ReturnType<typeof vi.fn<typeof fetch>>;

beforeEach(() => {
  fetchMock = vi.fn<typeof fetch>();
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("GET /api/report/:id", () => {
  it("serves the public sample without any unlock token", async () => {
    const { kv } = fakeKv();
    fetchMock.mockResolvedValueOnce(jsonResponse(reportDocument()));

    const response = await onRequestGet(context(getReport("sample"), makeEnv(kv), "sample"));
    expect(response.status).toBe(200);

    const [url, init] = fetchMock.mock.calls[0] ?? [];
    expect(String(url)).toBe(`${ORIGIN}/api/v1/reports/sample?locale=ja`);
    expect(new Headers(init?.headers).get("X-Internal-Secret")).toBe(SECRET);

    const body = await response.json();
    expect(body.tier).toBe("T1");
    expect(body.unlocked).toBe(true);
    // T1 keeps the evidence untouched: the T0 mask is never applied here.
    expect(body.result.checks[0].evidence).toEqual({
      records: ["v=spf1 include:_spf.example.org -all"],
    });
    expect(body.result.rendered.items[0].technical_spec).toContain("v=spf1");
    expect(response.headers.get("cache-control")).toBe("no-store");
  });

  it("rejects a sealed scan without calling the origin", async () => {
    const { kv } = fakeKv();
    const env = makeEnv(kv);

    const anonymous = await onRequestGet(context(getReport(SCAN_ID), env, SCAN_ID));
    expect(anonymous.status).toBe(403);
    expect((await anonymous.json()).error_code).toBe("REPORT_LOCKED");

    const wrong = await onRequestGet(
      context(getReport(SCAN_ID, "token=not-the-issued-token"), env, SCAN_ID),
    );
    expect(wrong.status).toBe(403);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("unlocks with the issued KV token and with the preview dev token", async () => {
    const { kv } = fakeKv({ [`t1_unlock:${SCAN_ID}`]: UNLOCK_TOKEN });
    // A `Response` body can be read once, so every call needs a fresh instance.
    fetchMock.mockImplementation(async () => jsonResponse(reportDocument()));

    const issued = await onRequestGet(
      context(getReport(SCAN_ID, `token=${UNLOCK_TOKEN}`), makeEnv(kv), SCAN_ID),
    );
    expect(issued.status).toBe(200);
    expect((await issued.json()).unlocked).toBe(true);

    // Preview helper: works without a KV entry, but never with a bad token.
    const { kv: emptyKv } = fakeKv();
    const devEnv = makeEnv(emptyKv, { T1_DEV_UNLOCK_TOKEN: "preview-dev-token" });
    const dev = await onRequestGet(
      context(getReport(SCAN_ID, "", { "X-T1-Unlock-Token": "preview-dev-token" }), devEnv, SCAN_ID),
    );
    expect(dev.status).toBe(200);

    const devWrong = await onRequestGet(context(getReport(SCAN_ID), devEnv, SCAN_ID));
    expect(devWrong.status).toBe(403);
  });

  it("rejects a malformed id and a non-GET method", async () => {
    const { kv } = fakeKv();
    const env = makeEnv(kv);

    const bad = await onRequestGet(context(getReport("not-a-scan-id"), env, "not-a-scan-id"));
    expect(bad.status).toBe(400);
    expect((await bad.json()).error_code).toBe("INVALID_REPORT_ID");

    const method = await onRequest(
      context(new Request("https://edge.test/api/report/sample", { method: "POST" }), env, "sample"),
    );
    expect(method.status).toBe(405);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
