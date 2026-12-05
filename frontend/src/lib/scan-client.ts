/**
 * Typed browser client for the Pages Functions BFF (`/api/config`, `/api/scan`).
 *
 * Scope contract:
 *
 * - This module is the only place that knows the wire shape of the BFF. The
 *   Astro components (`ScanForm` / `ScanProgress` / `ScoreResult`) stay
 *   presentational and receive already-typed documents.
 * - It mirrors the origin contract (`shared/schemas/scan_result.schema.json`) and
 *   the BFF envelope (`functions/api/scan.ts`); it never re-derives scores, never
 *   un-masks evidence and never renders copy — localized strings come from
 *   `~/i18n/ui` plus `result.rendered`, so the trilingual YAML dictionary stays
 *   the single source of truth (architecture §8.2).
 * - Browser-only: `fetch` runs against the same origin, so no base URL and no
 *   secret is ever part of the client bundle.
 *
 * Failure model (three distinct kinds, deliberately not collapsed):
 *
 * - `ScanApiError` — the BFF answered with `{error_code, message}`; `code` feeds
 *   `errorMessage(locale, code)` from `~/i18n/ui`.
 * - `ScanTimeoutError` — polling exceeded the budget; the UI offers a retry.
 * - `DOMException`/`AbortError` — the caller aborted (navigation, resubmit).
 */

import type { Locale } from "~/i18n/ui";

/* -------------------------------------------------------------------------- */
/* Wire contract                                                              */
/* -------------------------------------------------------------------------- */

export type Tier = "T0" | "T1" | "T2" | "T3";
export type CheckStatus = "PASS" | "WARN" | "FAIL" | "NA";
export type Grade = "A" | "B" | "C" | "D" | "F";
export type Category = "mail" | "web" | "domain";
export type AssigneeRole = "dns_admin" | "web_vendor" | "internal_ops";
export type CapId =
  | "CAP_WEB_TLS_CERT_VALIDITY_FAIL"
  | "CAP_DOM_RDAP_EXPIRY_LOCK_FAIL"
  | "CAP_MAIL_SPF_AND_DMARC_MISSING";

/** `queued → in_progress → completed`, or `failed` for infrastructure faults. */
export type ScanJobStatus = "queued" | "in_progress" | "completed" | "failed";

/** One of the 20 checks; `evidence` is `{"redacted": true}` at T0. */
export interface CheckEntry {
  id: string;
  category: Category;
  status: CheckStatus;
  points_earned: number;
  points_max: number;
  assignee_role: AssigneeRole;
  evidence: Record<string, unknown>;
  masked: boolean;
  duration_ms: number;
  error: string | null;
}

/** T0 hook entry: the checks behind the "top 3" list (max 3 items). */
export interface CriticalIssue {
  check_id: string;
  category: Category;
  assignee_role: AssigneeRole;
  rule_key: string;
}

/** One concrete public observation: a localizable label key plus its value. */
export interface EvidenceObservation {
  label: string;
  value: string;
}

/** T0-safe observations of one check (`result.public_evidence`, max 4 rows). */
export interface PublicEvidence {
  check_id: string;
  category: Category;
  observations: EvidenceObservation[];
}

/** A check the target already passes, with its concrete observed value. */
export interface PassedHighlight {
  check_id: string;
  category: Category;
  rule_key: string;
  evidence: string;
}

/** One infrastructure badge of the environment snapshot. */
export interface ProviderBadge {
  provider: string;
  evidence: string;
}

/** Certificate profile: issuer, validity window and days remaining. */
export interface TlsBadge {
  issuer: string;
  evidence: string;
  not_after: string;
  days_remaining: number;
}

/** Deterministic infrastructure badges shown above the T0 findings. */
export interface EnvironmentSnapshot {
  mail_provider: ProviderBadge;
  edge: ProviderBadge;
  tls: TlsBadge;
}

export interface CategoryScore {
  earned: number;
  max: number;
}

export interface ScanSummary {
  raw_score: number;
  final_score: number;
  grade: Grade;
  applied_caps: CapId[];
  category_scores: Record<Category, CategoryScore>;
  top_critical_issues: CriticalIssue[];
  /** Checks the target already passes, with their observed values (max 3). */
  passed_highlights: PassedHighlight[];
}


/** One FAIL/WARN check joined with its localized rule-dictionary entry. */
export interface RenderedItem {
  check_id: string;
  rule_key: string;
  status: "FAIL" | "WARN";
  status_label: string;
  title: string;
  description: string;
  business_impact: "fail" | "warn";
  impact_explanation: string;
  action_summary: string;
  subject_tag: string;
  /** Always `null` at T0 (hidden), populated for T1+. */
  technical_spec: string | null;
  /** Always `null` at T0 (hidden), populated for T1+. */
  verification_step: string | null;
  effort_minutes: number;
  assignee_role: AssigneeRole;
  role_label: string;
}

export interface RenderedEmail {
  role: AssigneeRole;
  role_label: string;
  subject: string;
  body: string;
  item_count: number;
  total_effort_minutes: number;
}

/** Deterministic localized remediation packet (no LLM, no timestamps). */
export interface RenderedReport {
  locale: Locale;
  tier: Tier;
  items: RenderedItem[];
  emails: RenderedEmail[];
  total_effort_minutes: number;
  applied_caps: CapId[];
  cap_explanations: string[];
}

/** The origin's `scan_result` document as served by the BFF after tier masking. */
export interface ScanResultDocument {
  schema_version: string;
  job_id: string;
  domain: string;
  tier: Tier;
  tenant_id: string;
  scanned_at: string;
  cached: boolean;
  locale?: Locale;
  rendered?: RenderedReport | null;
  /** Infrastructure badges derived from the collected DNS/HTTP data. */
  environment: EnvironmentSnapshot;
  /** T0-safe public observations per check, joined by `check_id`. */
  public_evidence: PublicEvidence[];
  summary: ScanSummary;
  checks: CheckEntry[];
}

/** Envelope of `POST /api/scan` (200 cache hit / 202 queued) and `GET /api/scan`. */
export interface ScanResponse {
  job_id: string;
  status: ScanJobStatus;
  domain: string | null;
  locale: Locale;
  tier: Tier;
  cached: boolean;
  error_code: string | null;
  result: ScanResultDocument | null;
  /** Present on 202: the polling path returned by the BFF. */
  poll_url?: string;
}

/** Body of `GET /api/config` — public values only (Turnstile site key, hints). */
export interface PublicConfig {
  site_url: string;
  turnstile: {
    site_key: string;
    required: boolean;
    bypass: boolean;
  };
  scan: {
    tier: Tier;
    locales: Locale[];
    default_locale: Locale;
    cache_ttl_seconds: number;
    poll_interval_ms: number;
    poll_timeout_ms: number;
  };
}

/* -------------------------------------------------------------------------- */
/* Errors                                                                     */
/* -------------------------------------------------------------------------- */

/** A BFF rejection carrying the shared `error_code` vocabulary. */
export class ScanApiError extends Error {
  /** HTTP status of the reply (or 400 for client-side pre-validation). */
  readonly status: number;
  /** `error_code` for `errorMessage()`; `null` when the body was not JSON. */
  readonly code: string | null;

  constructor(status: number, code: string | null, message: string) {
    super(message);
    this.name = "ScanApiError";
    this.status = status;
    this.code = code;
  }
}

/** Polling ran past the budget while the job was still `queued`/`in_progress`. */
export class ScanTimeoutError extends Error {
  constructor(message = "the scan did not finish within the polling budget") {
    super(message);
    this.name = "ScanTimeoutError";
  }
}

/** `error_code` of an API failure, for `errorMessage(locale, code)`. */
export function errorCodeOf(error: unknown): string | null {
  return error instanceof ScanApiError ? error.code : null;
}

/* -------------------------------------------------------------------------- */
/* Constants and helpers                                                      */
/* -------------------------------------------------------------------------- */

/** Per-request ceiling for config, start and cache-hit replies. */
const REQUEST_TIMEOUT_MS = 20_000;

/** Defaults mirroring `functions/_shared.ts`; `/api/config` overrides them. */
const DEFAULT_POLL_INTERVAL_MS = 2_000;
const DEFAULT_POLL_TIMEOUT_MS = 90_000;
const MIN_POLL_INTERVAL_MS = 500;

const MAX_DOMAIN_LENGTH = 253;
const IPV4_LITERAL = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD_LABEL = /^[a-z]{2,63}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Browser-side mirror of `normalizeDomain()` in `functions/_shared.ts`:
 * lowercase bare hostname, no scheme/userinfo/path/port/trailing dot; `null` for
 * IP literals, `localhost` and anything that is not a registrable hostname.
 *
 * Running it before submitting keeps an invalid domain from burning a Turnstile
 * token — the BFF still validates; this is only a fast path.
 */
export function normalizeDomainInput(raw: string): string | null {
  let value = raw.trim().toLowerCase();
  if (!value) return null;
  value = value.replace(/^[a-z][a-z0-9+.-]*:\/\//, ""); // scheme
  value = value.replace(/^[^@/]*@/, ""); // user info
  value = value.split(/[/?#]/)[0] ?? ""; // path, query, fragment
  value = value.replace(/:\d+$/, ""); // port
  value = value.replace(/\.+$/, ""); // fully-qualified trailing dot(s)
  if (!value || value.length > MAX_DOMAIN_LENGTH) return null;
  if (IPV4_LITERAL.test(value) || value.includes(":")) return null;
  const labels = value.split(".");
  if (labels.length < 2) return null;
  if (labels.some((label) => !DOMAIN_LABEL.test(label))) return null;
  return TLD_LABEL.test(labels[labels.length - 1] ?? "") ? value : null;
}

function abortReason(signal: AbortSignal | undefined): unknown {
  return signal?.reason ?? new DOMException("the request was aborted", "AbortError");
}

function toApiError(status: number, payload: unknown): ScanApiError {
  const record = isRecord(payload) ? payload : {};
  const code = typeof record.error_code === "string" ? record.error_code : null;
  const message =
    typeof record.message === "string"
      ? record.message
      : `the request failed with status ${status}`;
  return new ScanApiError(status, code, message);
}

/**
 * `fetch` + JSON + timeout in one place. A caller `signal` is forwarded, and a
 * timeout abort stays distinguishable from a caller abort.
 */
async function requestJson<T>(
  input: string,
  init: RequestInit = {},
  timeoutMs: number = REQUEST_TIMEOUT_MS,
): Promise<T> {
  const caller = init.signal ?? undefined;
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  const forwardAbort = () => controller.abort();

  caller?.addEventListener("abort", forwardAbort, { once: true });
  try {
    const response = await fetch(input, { ...init, signal: controller.signal });
    const payload: unknown = await response.json().catch(() => null);
    if (!response.ok) throw toApiError(response.status, payload);
    if (!isRecord(payload)) {
      throw new ScanApiError(response.status, null, "the scan service returned a malformed body");
    }
    return payload as T;
  } catch (error) {
    if (error instanceof ScanApiError) throw error;
    if (timedOut) throw new ScanTimeoutError("the scan service did not answer in time");
    throw error;
  } finally {
    clearTimeout(timer);
    caller?.removeEventListener("abort", forwardAbort);
  }
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return Promise.reject(abortReason(signal));
  return new Promise<void>((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(abortReason(signal));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

/* -------------------------------------------------------------------------- */
/* Endpoints                                                                  */
/* -------------------------------------------------------------------------- */

/** `GET /api/config` — Turnstile site key, locale list and polling hints. */
export function fetchConfig(signal?: AbortSignal): Promise<PublicConfig> {
  return requestJson<PublicConfig>("/api/config", { method: "GET", signal });
}

export interface StartScanOptions {
  /** Raw user input; normalized here so a typo never spends a Turnstile token. */
  domain: string;
  locale: Locale;
  /** Turnstile token, or `null` while the local bypass is active. */
  turnstileToken: string | null;
  signal?: AbortSignal;
}

/**
 * `POST /api/scan`. Resolves with `status: "completed"` on a 24h cache hit, or
 * with `queued`/`in_progress` for a fresh job — the caller switches on `status`.
 */
export async function startScan(options: StartScanOptions): Promise<ScanResponse> {
  const domain = normalizeDomainInput(options.domain);
  if (!domain) {
    throw new ScanApiError(
      400,
      "INVALID_DOMAIN",
      "a bare hostname such as example.com is required",
    );
  }
  return requestJson<ScanResponse>("/api/scan", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      domain,
      locale: options.locale,
      turnstile_token: options.turnstileToken ?? "",
    }),
    signal: options.signal,
  });
}

export interface FetchScanOptions {
  jobId: string;
  /** Re-renders `result.rendered` in this locale (architecture §8.2). */
  locale: Locale;
  signal?: AbortSignal;
}

/** `GET /api/scan?job_id=…` — one status/result read, masked for T0. */
export function fetchScan(options: FetchScanOptions): Promise<ScanResponse> {
  const query = new URLSearchParams({ job_id: options.jobId, locale: options.locale });
  return requestJson<ScanResponse>(`/api/scan?${query.toString()}`, {
    method: "GET",
    signal: options.signal,
  });
}

/**
 * Envelope of `GET /api/report/:id` — the same shape as `ScanResponse`, plus the
 * edge's unlock verdict and the T1 presentation already applied by the origin.
 */
export interface ReportResponse {
  job_id: string;
  status: ScanJobStatus;
  domain: string | null;
  locale: Locale;
  tier: Tier;
  cached: boolean;
  /** Always `true` on a 200: a sealed report is rejected with `REPORT_LOCKED`. */
  unlocked: boolean;
  error_code: string | null;
  result: ScanResultDocument | null;
}

export interface FetchReportOptions {
  /** `sample` (public preview) or the UUID of an unlocked scan. */
  scanId: string;
  /** Re-renders `result.rendered` in this locale. */
  locale: Locale;
  /** Unlock token issued with the purchase; absent keeps the report sealed. */
  token?: string | null;
  signal?: AbortSignal;
}

/**
 * `GET /api/report/:id` — T1 full report behind the edge unlock gate.
 *
 * The token travels in `X-T1-Unlock-Token` instead of the query string, so it is
 * not repeated in a request line; the BFF accepts either form. The reply is
 * `no-store` and already unmasked, so nothing here re-derives evidence.
 */
export function fetchReport(options: FetchReportOptions): Promise<ReportResponse> {
  const query = new URLSearchParams({ locale: options.locale });
  const headers: Record<string, string> = {};
  if (options.token) headers["X-T1-Unlock-Token"] = options.token;
  return requestJson<ReportResponse>(
    `/api/report/${encodeURIComponent(options.scanId)}?${query.toString()}`,
    { method: "GET", headers, signal: options.signal },
  );
}

export interface PollScanOptions {
  jobId: string;
  locale: Locale;
  /** From `/api/config` (`scan.poll_interval_ms`); clamped to 500ms. */
  intervalMs?: number;
  /** From `/api/config` (`scan.poll_timeout_ms`). */
  timeoutMs?: number;
  /** Aborting rejects with the caller's reason and stops all polling. */
  signal?: AbortSignal;
  /** Called after every successful read, e.g. to refresh the elapsed timer. */
  onUpdate?: (response: ScanResponse) => void;
}

/**
 * Poll until the job is terminal (`completed` / `failed`) and return that reply.
 * Throws `ScanTimeoutError` when the budget runs out — the UI maps it to
 * `progress.timeout` and offers `progress.retry`.
 */
export async function pollScan(options: PollScanOptions): Promise<ScanResponse> {
  const interval = Math.max(options.intervalMs ?? DEFAULT_POLL_INTERVAL_MS, MIN_POLL_INTERVAL_MS);
  const budget = Math.max(options.timeoutMs ?? DEFAULT_POLL_TIMEOUT_MS, interval);
  const deadline = Date.now() + budget;

  for (;;) {
    if (options.signal?.aborted) throw abortReason(options.signal);
    const response = await fetchScan({
      jobId: options.jobId,
      locale: options.locale,
      signal: options.signal,
    });
    options.onUpdate?.(response);
    if (response.status === "completed" || response.status === "failed") return response;
    if (Date.now() + interval > deadline) {
      throw new ScanTimeoutError(`status stayed "${response.status}" for ${budget}ms`);
    }
    await sleep(interval, options.signal);
  }
}

/**
 * Start (or reuse) a scan and return a terminal reply — the whole happy path the
 * scan page needs. `cached: true` replies resolve without polling.
 */
export async function runScan(
  options: StartScanOptions & Omit<PollScanOptions, "jobId" | "locale">,
): Promise<ScanResponse> {
  const start = await startScan(options);
  if (start.status === "completed" || start.status === "failed") return start;
  return pollScan({
    jobId: start.job_id,
    locale: options.locale,
    intervalMs: options.intervalMs,
    timeoutMs: options.timeoutMs,
    signal: options.signal,
    onUpdate: options.onUpdate,
  });
}
