/**
 * Keep the Astro compiler runnable on hosts whose CPU lacks AVX2.
 *
 * `@astrojs/compiler-rs` loads a per-platform napi binding
 * (`@astrojs/compiler-binding-linux-x64-gnu`, a Rust `.node` built with AVX2).
 * On a non-AVX2 CPU that `require()` raises SIGILL, which kills the whole Node
 * process — it cannot be caught, so no try/catch or env flag can recover. The
 * loader in `@astrojs/compiler-binding` only falls back to the WASI build when the
 * native package is *absent*, so the fix is:
 *
 *   1. delete `node_modules/@astrojs/compiler-binding-linux-x64-gnu`, and
 *   2. vendor `@astrojs/compiler-binding-wasm32-wasi` (same version) into
 *      `node_modules`, fetched with `npm pack` because npm refuses to install a
 *      `cpu: ["wasm32"]` package on an x64 host (EBADPLATFORM).
 *
 * Runs as `predev` / `prebuild`, is a no-op on AVX2 hosts and on other platforms,
 * and never fails the build: if vendoring is impossible the script only warns.
 */

import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const NATIVE = "compiler-binding-linux-x64-gnu";
const WASI = "compiler-binding-wasm32-wasi";
const SCOPE = join(ROOT, "node_modules", "@astrojs");
const WASI_TARGET = join(SCOPE, WASI);

/** `true` when `/proc/cpuinfo` advertises AVX2 (or the CPU is not x86 Linux). */
function cpuHasAvx2() {
  if (process.platform !== "linux") return true;
  try {
    return /(^|\s)avx2(\s|$)/m.test(readFileSync("/proc/cpuinfo", "utf8"));
  } catch {
    return true; // Unreadable /proc: assume a normal host and leave it alone.
  }
}

function bindingVersion() {
  try {
    const pkg = JSON.parse(readFileSync(join(SCOPE, "compiler-binding", "package.json"), "utf8"));
    return typeof pkg.version === "string" ? pkg.version : null;
  } catch {
    return null;
  }
}

function vendorWasi(version) {
  if (existsSync(join(WASI_TARGET, "astro.wasm32-wasi.wasm"))) return true;

  const spec = `@astrojs/${WASI}@${version}`;
  const staging = mkdtempSync(join(tmpdir(), "astro-wasi-"));
  try {
    execFileSync("npm", ["pack", spec, "--pack-destination", staging], { stdio: "ignore" });
    const tarball = readdirSync(staging).find((name) => name.endsWith(".tgz"));
    if (!tarball) throw new Error(`npm pack produced no tarball for ${spec}`);
    mkdirSync(WASI_TARGET, { recursive: true });
    execFileSync("tar", ["-xzf", join(staging, tarball), "-C", WASI_TARGET, "--strip-components=1"], {
      stdio: "ignore",
    });
    return existsSync(join(WASI_TARGET, "astro.wasm32-wasi.wasm"));
  } finally {
    rmSync(staging, { recursive: true, force: true });
  }
}

function main() {
  if (process.arch !== "x64" || cpuHasAvx2()) return;

  // The loader only reaches the WASI build once the native package is gone.
  rmSync(join(SCOPE, NATIVE), { recursive: true, force: true });

  const version = bindingVersion();
  if (!version) {
    console.warn("[ensure-portable-compiler] @astrojs/compiler-binding is not installed yet.");
    return;
  }
  if (vendorWasi(version)) {
    console.log(`[ensure-portable-compiler] no AVX2: using @astrojs/${WASI}@${version} (WASI).`);
  } else {
    console.warn(
      `[ensure-portable-compiler] could not vendor @astrojs/${WASI}@${version}; ` +
        "run this on an AVX2 host or vendor it manually.",
    );
  }
}

try {
  main();
} catch (error) {
  console.warn(`[ensure-portable-compiler] skipped: ${error instanceof Error ? error.message : error}`);
}
