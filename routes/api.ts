import { response, route } from '@stacksjs/router'
import { checkGuardianReadiness } from '../app/Guardian/observability'
import { buildGuardianOpenApiSpec } from '../app/Guardian/openapi'

/**
 * Guardian's public API routes. A route file is mounted only when app/Routes.ts lists it, and
 * this one is mounted under `/api`, so `/health` below answers `GET /api/health`.
 *
 * Framework routes (auth, dashboard, commerce, CMS, etc.) are loaded
 * automatically from storage/framework/defaults/routes/dashboard.ts.
 * You do NOT need to define them here. Only add your own custom routes.
 *
 * @see https://docs.stacksjs.com/routing
 */

// Public readiness probe: 200 when the database answers, 503 when it does not.
// It reports nothing else and reaches no other system, so it is safe to leave
// open and to poll often. The detailed report is GET /api/operator/health.
route.get('/health', async () => {
  const { httpStatus, report } = await checkGuardianReadiness()
  return response.json(report, httpStatus)
})

// Machine-readable OpenAPI 3.1.0 specification covering Guardian's API surface (#63).
route.get('/openapi.json', () => {
  return response.json(buildGuardianOpenApiSpec())
})

// `/coming-soon` is served as an STX view from
// `storage/framework/defaults/resources/views/coming-soon.stx`. The
// view auto-resolves through stx-serve, so no route registration is
// needed here. To activate the holding page across the whole app:
//
//   ./buddy coming-soon [--secret=my-magic-token]
//
// Launch the site with `./buddy launch`. Maintenance mode (503 page,
// distinct cookie + state file) is the separate `./buddy down` /
// `./buddy up` pair.
