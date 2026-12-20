import { rateLimit, response, route } from '@stacksjs/router'
import { readJsonBody, readTextBody } from '@stacksjs/router/body'
import { recordAudit, resolveActor } from '../app/Guardian/audit'
import { feedBlobResponse, feedKeyInfo, feedManifestResponse } from '../app/Guardian/feed'
import type { EnrolInput } from '../app/Guardian/ingest'
import { idParam } from '../app/Guardian/route-params'
import {
  ackHostCommand,
  createEnrolmentToken,
  enrolHost,
  parseEnrolmentTokenRequest,
  heartbeat,
  ingestCveExposure,
  ingestFindings,
  ingestScans,
  ingestWafEvents,
  parseOcsf,
  parseWafEvents,
  pollHostCommands,
  resolveHostPolicy,
  revokeHost,
  rotateCredential,
} from '../app/Guardian/ingest'

/**
 * Guardian's host API, mounted under `/api` (see app/Routes.ts).
 *
 * Hosts authenticate with their bearer credential (`host` middleware). Bodies are read with byte
 * limits; every batch endpoint is idempotent (see app/Guardian/ingest.ts). Feed distribution
 * (rule pack and CVE index, signed manifests, conditional requests) is in app/Guardian/feed.ts.
 */

const SMALL = 64 * 1024
const BATCH = 16 * 1024 * 1024

// Every route a host calls with its credential has two limits. The route-level one runs before
// the `host` middleware, so it can only count by client address: it is a coarse flood guard, set
// high enough that a fleet behind one NAT never reaches it. The real limit is per host credential,
// taken in the handler once the middleware has authenticated the host, so hosts sharing an
// address do not spend each other's budget.
const ADDRESS_LIMIT = 6000
const HOST_LIMITS = {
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

async function limitPerHost(request: any, endpoint: keyof typeof HOST_LIMITS): Promise<void> {
  await rateLimit(`host:${endpoint}`, HOST_LIMITS[endpoint], { identity: `host:${request.guardianHost.id}` }).per('minute')
}

// Enrolment: exchange a single-use token for a host credential. The enrolment token in the body is
// the credential, and an agent is not a browser holding a CSRF cookie, so the CSRF check is off.
route.post('/hosts/enrol', async (request: any) => {
  return response.json(enrolHost(await readJsonBody(request, SMALL) as EnrolInput), 201)
}).parseBody(false).skipCsrf().rateLimit(10, 'minute')

// Operator actions: signed-in accounts holding the operator role (app/Middleware/Operator.ts).
route.post('/hosts/enrolment-tokens', async (request: any) => {
  // A body that is not JSON is refused rather than read as a request for the default token.
  const { label, ttlHours } = parseEnrolmentTokenRequest(await readJsonBody(request, SMALL))
  const token = createEnrolmentToken(label, ttlHours)
  recordAudit({
    actor: await resolveActor(request),
    action: 'enrolment_token.created',
    targetType: 'enrolment_token',
    targetId: label ?? 'unlabelled',
    metadata: { ttlHours },
  })
  return response.json({ token }, 201)
}).parseBody(false).middleware('auth').middleware('operator')

route.post('/hosts/{id}/rotate', async (request: any) => {
  const hostId = idParam(request, 'Host')
  const credential = rotateCredential(hostId)
  recordAudit({
    actor: await resolveActor(request),
    action: 'host.credential_rotated',
    targetType: 'host',
    targetId: hostId,
  })
  return response.json({ credential })
}).middleware('auth').middleware('operator')

route.post('/hosts/{id}/revoke', async (request: any) => {
  const hostId = idParam(request, 'Host')
  revokeHost(hostId)
  recordAudit({
    actor: await resolveActor(request),
    action: 'host.revoked',
    targetType: 'host',
    targetId: hostId,
  })
  return response.json({ revoked: true })
}).middleware('auth').middleware('operator')

// Ingest (enrolled hosts).
route.post('/ingest/heartbeat', async (request: any) => {
  await limitPerHost(request, 'heartbeat')
  const result = heartbeat(request.guardianHost, await readJsonBody(request, SMALL) as Record<string, unknown>)
  return response.json({ ok: true, pendingCommands: result.pendingCommands })
}).parseBody(false).middleware('host').rateLimit(ADDRESS_LIMIT, 'minute')

// Host control plane: poll queued commands, report command completion, and fetch effective policy.
route.get('/hosts/commands', async (request: any) => {
  await limitPerHost(request, 'commands')
  return response.json({ commands: pollHostCommands(request.guardianHost) })
}).middleware('host').rateLimit(ADDRESS_LIMIT, 'minute')

route.post('/hosts/commands/{id}/ack', async (request: any) => {
  await limitPerHost(request, 'commands:ack')
  const body = await readJsonBody(request, SMALL) as Record<string, unknown>
  return response.json(ackHostCommand(request.guardianHost, idParam(request, 'Command'), body))
}).parseBody(false).middleware('host').rateLimit(ADDRESS_LIMIT, 'minute')

route.get('/hosts/policy', async (request: any) => {
  await limitPerHost(request, 'policy')
  return response.json(resolveHostPolicy(request.guardianHost))
}).middleware('host').rateLimit(ADDRESS_LIMIT, 'minute')

route.post('/ingest/scans', async (request: any) => {
  await limitPerHost(request, 'ingest:scans')
  const body = await readJsonBody(request, BATCH) as { scans?: unknown }
  return response.json(ingestScans(request.guardianHost, body.scans))
}).parseBody(false).middleware('host').rateLimit(ADDRESS_LIMIT, 'minute')

route.post('/ingest/findings', async (request: any) => {
  await limitPerHost(request, 'ingest:findings')
  const body = await readJsonBody(request, BATCH) as { findings?: unknown, completedChecks?: unknown, suppressedKeys?: unknown }
  return response.json(ingestFindings(request.guardianHost, body.findings, { completedChecks: body.completedChecks, suppressedKeys: body.suppressedKeys }))
}).parseBody(false).middleware('host').rateLimit(ADDRESS_LIMIT, 'minute')

route.post('/ingest/cve', async (request: any) => {
  await limitPerHost(request, 'ingest:cve')
  return response.json(ingestCveExposure(request.guardianHost, await readJsonBody(request, BATCH) as Record<string, unknown>))
}).parseBody(false).middleware('host').rateLimit(ADDRESS_LIMIT, 'minute')

// WAF events: Guardian JSON (`{ "events": [...] }`) or zig-waf OCSF lines from ts-cloud's forwarder.
route.post('/ingest/waf', async (request: any) => {
  await limitPerHost(request, 'ingest:waf')
  const type = String(request.headers?.get?.('content-type') ?? '')
  if (type.includes('ndjson')) {
    const { events, skipped } = parseOcsf(await readTextBody(request, BATCH))
    return response.json({ ...ingestWafEvents(request.guardianHost, events), skipped })
  }
  const body = await readJsonBody(request, BATCH) as { events?: unknown }
  return response.json(ingestWafEvents(request.guardianHost, parseWafEvents(body.events)))
}).parseBody(false).middleware('host').rateLimit(ADDRESS_LIMIT, 'minute')

// Feed distribution (enrolled hosts). Only the kinds `rules` and `cve` exist; anything else is 404.
// Limited per host credential, like the rest of the host API (see HOST_LIMITS).

function header(request: any, name: string): string | null {
  return request.headers?.get?.(name) ?? null
}

// The key a host pinned at enrolment, repeated so an agent can notice a rotation.
route.get('/feeds/key', async (request: any) => {
  await limitPerHost(request, 'feeds:key')
  const key = feedKeyInfo()
  return key ? response.json(key) : response.json({ error: 'Feed signing is not configured' }, 404)
}).middleware('host').rateLimit(ADDRESS_LIMIT, 'minute')

route.get('/feeds/{kind}/manifest', async (request: any) => {
  await limitPerHost(request, 'feeds:manifest')
  return feedManifestResponse(request.params?.kind, header(request, 'if-none-match'))
}).middleware('host').rateLimit(ADDRESS_LIMIT, 'minute')

route.get('/feeds/{kind}/blob', async (request: any) => {
  await limitPerHost(request, 'feeds:blob')
  return feedBlobResponse(request.params?.kind, header(request, 'if-none-match'), header(request, 'if-match'))
}).middleware('host').rateLimit(ADDRESS_LIMIT, 'minute')
