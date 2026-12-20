import { existsSync } from 'node:fs'
import { join, resolve } from 'node:path'

/**
 * Where the zav engine is, for the suites that drive the real one.
 *
 * The checkout is `GUARDIAN_ZAV_REPO`, else a sibling `zig-anti-virus` checkout; the binary is
 * `GUARDIAN_ZAV_BIN`, else that checkout's `zig-out/bin/zav`. A machine without them skips those
 * tests and says why. A job that builds zav sets `GUARDIAN_REQUIRE_ZAV=1`, so a missing engine
 * there fails the run instead of passing it with the engine's tests quietly skipped.
 */
const ROOT = resolve(import.meta.dir, '../..')

export const ZAV_CHECKOUT = process.env.GUARDIAN_ZAV_REPO
  || (existsSync(resolve(ROOT, '../zig-anti-virus'))
    ? resolve(ROOT, '../zig-anti-virus')
    : resolve(ROOT, '../../Libraries/zig-anti-virus'))

export const ZAV_BIN = process.env.GUARDIAN_ZAV_BIN || join(ZAV_CHECKOUT, 'zig-out/bin/zav')

/** Options for running zav in a test: killed if it runs on, so a hung engine fails the run instead of outliving it. */
export const ZAV_RUN = { timeout: 120_000, killSignal: 'SIGKILL' } as const

/** Whether this run must have the engine: set by the CI job that builds it. */
export const ZAV_REQUIRED = process.env.GUARDIAN_REQUIRE_ZAV === '1'

/**
 * Whether a precondition for the engine-backed tests holds. When it does not, the tests are
 * skipped with `reason` printed, unless the run requires the engine, which then fails here.
 */
export function engineAvailable(available: boolean, reason: string): boolean {
  if (available)
    return true
  if (ZAV_REQUIRED)
    throw new Error(`GUARDIAN_REQUIRE_ZAV is set, but ${reason}`)
  console.warn(`skipping the zav-backed tests: ${reason}`)
  return false
}
