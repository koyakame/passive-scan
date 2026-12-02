/**
 * Minimal ambient typings for the Workers runtime used by `functions/api/*`.
 *
 * `@cloudflare/workers-types` is intentionally NOT a dependency of this project:
 * the BFF only touches `KVNamespace`, `Request`/`Response` and `fetch`, so the
 * subset below keeps `astro check` (tsc) honest without adding a package. When
 * the project later needs bindings such as R2 or Durable Objects, add the real
 * types instead of growing this file.
 */

declare interface KVNamespace {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>;
}

interface PagesFunctionContext<Env> {
  request: Request;
  env: Env;
  params: Record<string, string | string[]>;
  next: () => Promise<Response>;
  waitUntil: (promise: Promise<unknown>) => void;
}

declare type PagesFunction<Env> = (
  context: PagesFunctionContext<Env>,
) => Response | Promise<Response>;
