/**
 * Offline unit tests for the Pages Functions BFF (`functions/api/scan.ts`).
 *
 * `workerd` cannot run on this host (its CPU lacks AVX2), so the handlers are
 * exercised as plain ES modules: `env.SCAN_CACHE` is an in-memory KV stand-in and
 * the global `fetch` is a `vi.fn()`. That covers the Turnstile handshake, the 24h
 * KV cache (hit, miss and write-on-completion) and the proxied origin calls
 * without a Workers runtime. Run with `npm test` (Vitest).
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { Env } from "../functions/_shared";
import { onRequestGet, onRequestPost } from "../functions/api/scan";

const ORIGIN = "http://origin.test";
const SECRET = "test-internal-secret";
const TURNSTILE_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
const JOB_ID = "6f1d9f8a-1d5c-4b6a-9c2e-3f0a1b2c3d4e";

interface PutCall {
  key: string;
  value: string;
  expirationTtl?: number;
}

/** In-memory `KVNamespace` stand-in that records every write. */
function fakeKv(initial: Record<string, string> = {}) {
  const store = new Map<string, string>(Object.entries(initial));
  const puts: PutCall[] = [];
  const kv = {
    async get(key: string): Promise<string | null> {
      return store.get(key) ?? null;
    },
    async put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void> {
      store.set(key, value);
      puts.push({ key, value, expirationTtl: options?.expirationTtl });
    },
  };
  return { kv: kv as unknown as KVNamespace, store, puts };
}

function makeEnv(kv: KVNamespace): Env {
  return {
    SCAN_CACHE: kv,
    BACKEND_ORIGIN: ORIGIN,
    INTERNAL_API_SECRET: SECRET,
    TURNSTILE_SECRET_KEY: "turnstile-secret",
    TURNSTILE_BYPASS: "false",
  };
}

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "content-type": "application/json" },
  });
}

type ScanContext = Parameters<typeof onRequestPost>[0];

function context(request: Request, env: Env): ScanContext {
  return {
    request,
    env,
    params: {},
    next: () => Promise.resolve(new Response(null, { status: 404 })),
    waitUntil: () => undefined,
  };
}

function postScan(body: Record<string, unknown>, headers: Record<string, string> = {}): Request {
  return new Request("https://edge.test/api/scan", {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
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

describe("POST /api/scan", () => {
  it("rejects the request when Turnstile verification fails", async () => {
    fetchMock.mockResolvedValue(
      jsonResponse({ success: false, "error-codes": ["invalid-input-response"] }),
    );
    const { kv, puts } = fakeKv();

    const response = await onRequestPost(
      context(
        postScan({
          domain: "https://Example.com/login",
          turnstile_token: "a-token",
          locale: "en",
        }),
        makeEnv(kv),
      ),
    );

    expect(response.status).toBe(403);
    const body = await response.json();
    expect(body.error_code).toBe("TURNSTILE_FAILED");
    // Only the siteverify call happened: the origin was never contacted.
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(String(fetchMock.mock.calls[0]?.[0])).toBe(TURNSTILE_URL);
    expect(puts).toHaveLength(0);
  });

  it("serves the 24h KV entry without touching the origin on a cache hit", async () => {
    const cachedDocument = {
      job_id: JOB_ID,
      domain: "example.com",
      tier: "T0",
      checks: [],
      summary: { final_score: 88, grade: "B" },
    };
    const { kv, puts } = fakeKv({
      "scan:t0:example.com:ja": JSON.stringify(cachedDocument),
    });
    fetchMock.mockResolvedValue(jsonResponse({ success: true }));

    const response = await onRequestPost(
      context(postScan({ domain: "example.com", turnstile_token: "a-token" }), makeEnv(kv)),
    );

    expect(response.status).toBe(200);
    const body = await response.json();
    expect(body.cached).toBe(true);
    expect(body.locale).toBe("ja");
    expect(body.result.domain).toBe("example.com");
    // Turnstile only: the origin is never called…
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(String(fetchMock.mock.calls[0]?.[0])).toBe(TURNSTILE_URL);
    // …and a cache hit never spends one of the 1k daily KV writes.
    expect(puts).toHaveLength(0);
  });

  it("forwards a cache miss to the origin with the internal secret and returns 202", async () => {
    fetchMock.mockImplementation(async (input) => {
      const url = String(input);
      if (url === TURNSTILE_URL) return jsonResponse({ success: true });
      return jsonResponse({ job_id: JOB_ID, status: "queued", domain: "example.com" }, 202);
    });
    const { kv } = fakeKv();

    const response = await onRequestPost(
      context(
        postScan({ domain: "example.com", turnstile_token: "a-token", locale: "en" }),
        makeEnv(kv),
      ),
    );

    expect(response.status).toBe(202);
    const body = await response.json();
    expect(body.job_id).toBe(JOB_ID);
    expect(body.status).toBe("queued");
    expect(body.cached).toBe(false);
    expect(body.poll_url).toBe(`/api/scan?job_id=${JOB_ID}&locale=en`);

    const originCall = fetchMock.mock.calls.find(([input]) => String(input).startsWith(ORIGIN));
    expect(originCall).toBeDefined();
    expect(String(originCall?.[0])).toBe(`${ORIGIN}/api/v1/scans`);
    const init = originCall?.[1] as RequestInit | undefined;
    expect(init?.method).toBe("POST");
    expect(JSON.parse(String(init?.body))).toEqual({
      domain: "example.com",
      tier: "T0",
      tenant_id: "default",
      locale: "en",
    });
    expect(new Headers(init?.headers).get("X-Internal-Secret")).toBe(SECRET);
  });
});

describe("GET /api/scan", () => {
  it("caches a completed job for 24h (unmasked) and masks the T0 response", async () => {
    const originResult = {
      domain: "example.com",
      tier: "T0",
      job_id: JOB_ID,
      checks: [{ id: "SPF", status: "PASS", evidence: { record: "v=spf1 -all" } }],
      summary: { final_score: 92, grade: "A" },
    };
    const { kv, puts } = fakeKv();
    fetchMock.mockResolvedValue(
      jsonResponse({ status: "completed", domain: "example.com", result: originResult }),
    );

    const response = await onRequestGet(
      context(
        new Request(`https://edge.test/api/scan?job_id=${JOB_ID}&locale=zh-HK`),
        makeEnv(kv),
      ),
    );

    expect(response.status).toBe(200);
    const body = await response.json();
    expect(body.status).toBe("completed");
    // T0 masking is applied per response…
    expect(body.result.checks[0].masked).toBe(true);
    expect(body.result.checks[0].evidence).toEqual({ redacted: true });

    // …while KV keeps the unmasked document under `scan:t0:<domain>:<locale>`.
    expect(puts).toHaveLength(1);
    expect(puts[0]?.key).toBe("scan:t0:example.com:zh-HK");
    expect(puts[0]?.expirationTtl).toBe(86_400);
    const stored = JSON.parse(puts[0]?.value ?? "{}") as typeof originResult;
    expect(stored.checks[0]?.evidence).toEqual({ record: "v=spf1 -all" });
  });
});
