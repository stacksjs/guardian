import { HttpError } from '@stacksjs/error-handling'
import { rateLimit } from '@stacksjs/router'
import type { authenticateHost } from './ingest'

/** The largest single-object body a host sends (enrolment, acknowledgements, CVE reports). */
export const HOST_BODY_LIMIT = 64 * 1024
/** The largest batch a host uploads in one request (scans, findings, WAF events). */
export const HOST_BATCH_LIMIT = 16 * 1024 * 1024

/**
 * Requests per minute each host credential may make to each endpoint. The route-level limit in
 * routes/guardian.ts runs before the `host` middleware, so it can only count by client address:
 * a coarse flood guard set high enough that a fleet behind one NAT never reaches it. This is the
 * real limit, taken once the middleware has authenticated the host, so hosts sharing an address
 * do not spend each other's budget.
 */
export const HOST_LIMITS = {
  'heartbeat': 120,
  'commands': 120,
  'commands:ack': 120,
  'policy': 60,
  'ingest:scans': 600,
  'ingest:findings': 120,
  'ingest:cve': 60,
  'ingest:waf': 600,
  'feeds:key': 30,
  'feeds:manifest': 60,
  'feeds:blob': 30,
} as const

/** A host the `host` middleware (app/Middleware/HostAuth.ts) authenticated. */
export type AuthenticatedHost = NonNullable<ReturnType<typeof authenticateHost>>

/**
 * The host the `host` middleware authenticated for this request. A route that reaches here
 * without it was registered without the middleware, so it is refused, not served anonymously.
 */
export function requestHost(request: object): AuthenticatedHost {
  const host = (request as { guardianHost?: AuthenticatedHost }).guardianHost
  if (!host)
    throw new HttpError(401, 'Unknown or revoked host credential')
  return host
}

/** Spend one request of the authenticated host's budget for `endpoint`. */
export async function limitPerHost(request: object, endpoint: keyof typeof HOST_LIMITS): Promise<void> {
  await rateLimit(`host:${endpoint}`, HOST_LIMITS[endpoint], { identity: `host:${requestHost(request).id}` }).per('minute')
}

/** A request header, or null when the request has none by that name. */
export function requestHeader(request: { headers?: Headers }, name: string): string | null {
  return request.headers?.get?.(name) ?? null
}
