import type { RouteRegistry } from '@stacksjs/router'

/**
 * Route files and their prefixes. `routes/guardian.ts` is the host API (enrolment and ingest),
 * mounted under `/api` next to `routes/api.ts`.
 *
 * Every operator response holds fleet data (detections, paths, addresses, the audit log and the
 * exports built from them), so no browser or proxy cache keeps one. Each signed-in account may
 * make 600 operator requests a minute, counted per account, not per address, so operators
 * sharing an office address do not spend each other's budget.
 */
export default {
  'api': 'api',
  'guardian': { path: 'guardian', prefix: 'api' },
  'operator': { path: 'operator', prefix: 'api/operator', middleware: ['cache.headers:no_store', 'throttle:600,1'] },
} satisfies RouteRegistry
