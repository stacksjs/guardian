import type { RouteRegistry } from '@stacksjs/router'

/**
 * Route files and their prefixes. `routes/guardian.ts` is the host API (enrolment and ingest),
 * mounted under `/api` next to `routes/api.ts`.
 *
 * Every operator response holds fleet data (detections, paths, addresses, the audit log and the
 * exports built from them), so no browser or proxy cache keeps one.
 */
export default {
  'api': 'api',
  'guardian': { path: 'guardian', prefix: 'api' },
  'operator': { path: 'operator', prefix: 'api/operator', middleware: 'cache.headers:no_store' },
} satisfies RouteRegistry
