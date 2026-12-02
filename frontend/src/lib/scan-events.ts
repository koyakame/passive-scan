/**
 * Typed window-event bus shared by the three scan islands.
 *
 * This project deliberately ships no client framework: `ScanForm` (the
 * orchestrator), `ScanProgress` and `ScoreResult` are three independent scripts
 * bundled by Astro. They coordinate only through these events, so every island
 * stays presentational and can be placed on a page on its own.
 *
 * The event names are `const` literals, so `ScanEventMap` makes a listener's
 * payload type-checked: subscribing to `SCAN_RESULT_EVENT` cannot be handed a
 * progress reply.
 */

import type { ScanResponse } from "~/lib/scan-client";

export const SCAN_START_EVENT = "passive-scan:start";
export const SCAN_UPDATE_EVENT = "passive-scan:update";
export const SCAN_RESULT_EVENT = "passive-scan:result";
export const SCAN_ERROR_EVENT = "passive-scan:error";
export const SCAN_RETRY_EVENT = "passive-scan:retry";

/** A submission was accepted: every panel resets and the progress panel opens. */
export interface ScanStartDetail {
  domain: string;
}

/** One poll reply (`queued` / `in_progress`), forwarded for the elapsed timer. */
export interface ScanUpdateDetail {
  response: ScanResponse;
}

/** A terminal reply that carries the result document. */
export interface ScanResultDetail {
  response: ScanResponse;
  /** `scan.cache_ttl_seconds` from `/api/config`, for `result.cachedNote`. */
  cacheTtlSeconds: number;
}

export interface ScanErrorDetail {
  /** BFF `error_code`; `null` for a timeout or an unexpected client fault. */
  code: string | null;
  /** `true` only when retrying can fix it, i.e. a polling timeout. */
  retryable: boolean;
}

/** Event name -> payload, so `dispatch` and `on` cannot disagree. */
export interface ScanEventMap {
  [SCAN_START_EVENT]: ScanStartDetail;
  [SCAN_UPDATE_EVENT]: ScanUpdateDetail;
  [SCAN_RESULT_EVENT]: ScanResultDetail;
  [SCAN_ERROR_EVENT]: ScanErrorDetail;
  [SCAN_RETRY_EVENT]: undefined;
}

export function dispatchScanEvent<K extends keyof ScanEventMap>(
  name: K,
  detail: ScanEventMap[K],
): void {
  window.dispatchEvent(new CustomEvent<ScanEventMap[K]>(name, { detail }));
}

/** Subscribe to one event; the returned function removes the listener. */
export function onScanEvent<K extends keyof ScanEventMap>(
  name: K,
  handler: (detail: ScanEventMap[K]) => void,
): () => void {
  const listener = (event: Event): void => {
    handler((event as CustomEvent<ScanEventMap[K]>).detail);
  };
  window.addEventListener(name, listener);
  return () => window.removeEventListener(name, listener);
}
