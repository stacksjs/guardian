/**
 * Prints, as one JSON line, every registered route that runs no middleware.
 *
 * Run it in its own process with the environment of the deployment you want to check: the
 * framework decides at import time whether a route gets `auth`, from `APP_ENV` and `APP_URL`
 * (`isLocalDeployment()` in `@stacksjs/env`), so a test process, which counts as local, sees
 * routes open that a production server guards. tests/feature/public-surface.test.ts runs it.
 */
import process from 'node:process'
import { listRegisteredRoutes } from '@stacksjs/router'
import { http } from '@stacksjs/testing'

await http.get('/api/health')

const routes = listRegisteredRoutes() as Array<{ method: string, path: string, middleware?: unknown[] }>
const open = routes
  .filter(r => !r.middleware || r.middleware.length === 0)
  .map(r => `${r.method} ${r.path}`)

console.log(`OPEN_ROUTES ${JSON.stringify({ total: routes.length, open })}`)
process.exit(0)
