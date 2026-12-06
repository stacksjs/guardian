import { response, route } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { recordAudit, resolveActor } from '../app/Guardian/audit'
import {
  type ParanoiaLevel,
  addSiteExclusion,
  approveVirtualPatch,
  assignPolicyRecord,
  buildCorrelatedIncidents,
  configureMalwareBazaar,
  createPolicyRecord,
  detectionsToCsv,
  diffPolicyRecord,
  getDetectionDetail,
  getHostDetail,
  getOverviewData,
  getWafOverview,
  graduateSiteToBlocking,
  listAuditLogs,
  listCveExposures,
  listDetections,
  listEnrolmentTokens,
  listFederatedNodes,
  listHosts,
  listPoliciesWithAssignments,
  listQuarantineItems,
  listSignatureFeeds,
  proposeVirtualPatchesForHost,
  queueQuarantineAction,
  removeHost,
  revokeEnrolmentToken,
  rollbackSiteToDetection,
  rollbackVirtualPatch,
  suppressFinding,
  unsuppressFinding,
  updatePolicyRecord,
  updateSiteGraduationChecks,
} from '../app/Guardian/operator-api'
import { getSettingsSnapshot, setSetting } from '../app/Guardian/settings'

/**
 * Operator API routes mounted under `/api/operator` (app/Routes.ts).
 * Every route requires both `auth` and `operator` middleware.
 */
const SMALL = 256 * 1024

function queryParam(request: any, key: string): string | undefined {
  try {
    const url = new URL(request.url ?? 'http://localhost/')
    return url.searchParams.get(key) ?? undefined
  }
  catch {
    return undefined
  }
}

route.get('/overview', () => {
  return response.json(getOverviewData())
}).middleware('auth').middleware('operator')

route.get('/detections', (request: any) => {
  const hostId = queryParam(request, 'hostId')
  const data = listDetections({
    hostId: hostId ? Number(hostId) : undefined,
    severity: queryParam(request, 'severity'),
    signature: queryParam(request, 'signature'),
    source: queryParam(request, 'source'),
    sha256: queryParam(request, 'sha256'),
    since: queryParam(request, 'since'),
    until: queryParam(request, 'until'),
    groupBy: queryParam(request, 'groupBy'),
  })
  if (queryParam(request, 'format') === 'csv') {
    return new Response(detectionsToCsv(data.items), {
      status: 200,
      headers: {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': 'attachment; filename="guardian-detections.csv"',
      },
    })
  }
  return response.json(data)
}).middleware('auth').middleware('operator')

route.get('/detections/{id}', (request: any) => {
  return response.json(getDetectionDetail(Number(request.params.id)))
}).middleware('auth').middleware('operator')

route.get('/quarantine', (request: any) => {
  const hostId = queryParam(request, 'hostId')
  return response.json({
    items: listQuarantineItems({
      state: queryParam(request, 'state'),
      hostId: hostId ? Number(hostId) : undefined,
    }),
  })
}).middleware('auth').middleware('operator')

route.post('/quarantine/restore', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as {
    ids?: number[]
    confirmed?: boolean
    expectedCount?: number
    overrideSignature?: boolean
    reason?: string
  }
  return response.json(queueQuarantineAction({
    action: 'restore',
    ids: Array.isArray(body.ids) ? body.ids.map(Number) : [],
    confirmed: body.confirmed === true,
    expectedCount: Number(body.expectedCount ?? -1),
    overrideSignature: body.overrideSignature === true,
    reason: body.reason,
    actor: await resolveActor(request),
  }))
}).parseBody(false).middleware('auth').middleware('operator')

route.post('/quarantine/delete', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as {
    ids?: number[]
    confirmed?: boolean
    expectedCount?: number
    reason?: string
  }
  return response.json(queueQuarantineAction({
    action: 'delete',
    ids: Array.isArray(body.ids) ? body.ids.map(Number) : [],
    confirmed: body.confirmed === true,
    expectedCount: Number(body.expectedCount ?? -1),
    reason: body.reason,
    actor: await resolveActor(request),
  }))
}).parseBody(false).middleware('auth').middleware('operator')

route.get('/hosts', () => {
  return response.json({ hosts: listHosts() })
}).middleware('auth').middleware('operator')

route.get('/hosts/enrolment-tokens', () => {
  return response.json({ tokens: listEnrolmentTokens() })
}).middleware('auth').middleware('operator')

route.delete('/hosts/enrolment-tokens/{id}', async (request: any) => {
  return response.json(revokeEnrolmentToken(Number(request.params.id), await resolveActor(request)))
}).middleware('auth').middleware('operator')

route.get('/hosts/{id}', (request: any) => {
  return response.json(getHostDetail(Number(request.params.id)))
}).middleware('auth').middleware('operator')

route.delete('/hosts/{id}', async (request: any) => {
  const body = await readJsonBody(request, SMALL).catch(() => ({})) as { reason?: string }
  return response.json(removeHost(Number(request.params.id), await resolveActor(request), body.reason))
}).parseBody(false).middleware('auth').middleware('operator')

route.post('/findings/{id}/suppress', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as { reason?: string, expiresAt?: string | null }
  return response.json(suppressFinding(
    Number(request.params.id),
    { reason: String(body.reason ?? ''), expiresAt: body.expiresAt ?? null },
    await resolveActor(request),
  ))
}).parseBody(false).middleware('auth').middleware('operator')

route.post('/findings/{id}/unsuppress', async (request: any) => {
  return response.json(unsuppressFinding(Number(request.params.id), await resolveActor(request)))
}).middleware('auth').middleware('operator')

route.get('/cves', (request: any) => {
  return response.json(listCveExposures({
    kevOnly: queryParam(request, 'kev') === 'true',
    cveId: queryParam(request, 'cve'),
    ecosystem: queryParam(request, 'ecosystem'),
  }))
}).middleware('auth').middleware('operator')

route.post('/cves/propose-patches', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as { hostId?: number }
  const patches = proposeVirtualPatchesForHost(Number(body.hostId))
  return response.json({ patches }, 201)
}).parseBody(false).middleware('auth').middleware('operator')

route.post('/virtual-patches/{id}/approve', async (request: any) => {
  const body = await readJsonBody(request, SMALL).catch(() => ({})) as { reason?: string }
  return response.json(await approveVirtualPatch(
    Number(request.params.id),
    await resolveActor(request),
    String(body.reason ?? 'Approved by operator'),
  ))
}).parseBody(false).middleware('auth').middleware('operator')

route.post('/virtual-patches/{id}/rollback', async (request: any) => {
  const body = await readJsonBody(request, SMALL).catch(() => ({})) as { reason?: string }
  return response.json(await rollbackVirtualPatch(
    Number(request.params.id),
    await resolveActor(request),
    String(body.reason ?? 'Rolled back by operator'),
  ))
}).parseBody(false).middleware('auth').middleware('operator')

route.get('/waf/overview', (request: any) => {
  return response.json(getWafOverview({ site: queryParam(request, 'site') }))
}).middleware('auth').middleware('operator')

route.get('/waf/fleet', async () => {
  return response.json(await listFederatedNodes())
}).middleware('auth').middleware('operator')

route.post('/waf/sites/{site}/exclusions', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as { ruleId?: number, pathPattern?: string, reason?: string }
  return response.json(addSiteExclusion(
    decodeURIComponent(String(request.params.site)),
    body,
    await resolveActor(request),
  ), 201)
}).parseBody(false).middleware('auth').middleware('operator')

route.patch('/waf/sites/{site}/checklist', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as {
    crsGatesPassed?: boolean
    detectionStartedAt?: string
    fpRate?: number
    maxFpRate?: number
    minDetectionDays?: number
    exclusionsReviewed?: boolean
    paranoiaLevel?: ParanoiaLevel
  }
  return response.json(updateSiteGraduationChecks(
    decodeURIComponent(String(request.params.site)),
    body,
    await resolveActor(request),
  ))
}).parseBody(false).middleware('auth').middleware('operator')

route.post('/waf/sites/{site}/graduate', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as { reason?: string }
  return response.json(graduateSiteToBlocking(
    decodeURIComponent(String(request.params.site)),
    await resolveActor(request),
    String(body.reason ?? ''),
  ))
}).parseBody(false).middleware('auth').middleware('operator')

route.post('/waf/sites/{site}/rollback', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as { reason?: string }
  return response.json(rollbackSiteToDetection(
    decodeURIComponent(String(request.params.site)),
    await resolveActor(request),
    String(body.reason ?? ''),
  ))
}).parseBody(false).middleware('auth').middleware('operator')

route.get('/incidents', (request: any) => {
  const win = queryParam(request, 'windowMinutes')
  return response.json({
    incidents: buildCorrelatedIncidents(win ? Number(win) : undefined),
  })
}).middleware('auth').middleware('operator')

route.get('/feeds', () => {
  return response.json(listSignatureFeeds())
}).middleware('auth').middleware('operator')

route.post('/feeds/malwarebazaar', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as { enabled?: boolean, apiKey?: string, termsAccepted?: boolean }
  return response.json(configureMalwareBazaar({
    enabled: Boolean(body.enabled),
    apiKey: body.apiKey,
    termsAccepted: body.termsAccepted,
  }, await resolveActor(request)))
}).parseBody(false).middleware('auth').middleware('operator')

route.get('/policies', () => {
  return response.json({ policies: listPoliciesWithAssignments() })
}).middleware('auth').middleware('operator')

route.post('/policies', async (request: any) => {
  const body = await readJsonBody(request, SMALL)
  return response.json({ policy: createPolicyRecord(body, await resolveActor(request)) }, 201)
}).parseBody(false).middleware('auth').middleware('operator')

route.post('/policies/{id}/diff', async (request: any) => {
  const body = await readJsonBody(request, SMALL)
  return response.json(diffPolicyRecord(Number(request.params.id), body))
}).parseBody(false).middleware('auth').middleware('operator')

route.put('/policies/{id}', async (request: any) => {
  const body = await readJsonBody(request, SMALL)
  return response.json(updatePolicyRecord(Number(request.params.id), body, await resolveActor(request)))
}).parseBody(false).middleware('auth').middleware('operator')

route.post('/policies/{id}/assign', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as { targetType: 'host' | 'role' | 'platform' | 'all', targetValue: string }
  return response.json({ policy: assignPolicyRecord(Number(request.params.id), body, await resolveActor(request)) })
}).parseBody(false).middleware('auth').middleware('operator')

route.get('/settings', () => {
  return response.json(getSettingsSnapshot())
}).middleware('auth').middleware('operator')

route.patch('/settings', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as Record<string, unknown>
  const actor = await resolveActor(request)
  if (typeof body.staleHostMinutes === 'number' && body.staleHostMinutes >= 1)
    setSetting('stale_host_minutes', Math.trunc(body.staleHostMinutes), actor)
  if (typeof body.correlationWindowMinutes === 'number' && body.correlationWindowMinutes >= 1)
    setSetting('correlation_window_minutes', Math.trunc(body.correlationWindowMinutes), actor)
  if (typeof body.wafControllerUrl === 'string')
    setSetting('waf_controller_url', body.wafControllerUrl.trim(), actor)
  if (typeof body.wafControllerToken === 'string')
    setSetting('waf_controller_token', body.wafControllerToken.trim(), actor)

  recordAudit({
    actor,
    action: 'settings.updated',
    targetType: 'settings',
    targetId: 'guardian',
    metadata: { keys: Object.keys(body).filter(k => !k.toLowerCase().includes('token') && !k.toLowerCase().includes('key')) },
  })
  return response.json(getSettingsSnapshot())
}).parseBody(false).middleware('auth').middleware('operator')

route.get('/audit-logs', (request: any) => {
  const limit = queryParam(request, 'limit')
  return response.json({
    logs: listAuditLogs({
      action: queryParam(request, 'action'),
      targetType: queryParam(request, 'targetType'),
      limit: limit ? Number(limit) : 100,
    }),
  })
}).middleware('auth').middleware('operator')
