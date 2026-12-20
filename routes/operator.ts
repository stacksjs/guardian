import { authenticatedUser } from '@stacksjs/auth/middleware'
import { response, route } from '@stacksjs/router'
import { readJsonBody } from '@stacksjs/router/body'
import { cveExposuresToCycloneDxVex, detectionsToSarif, incidentsToStixBundle } from '../packages/core/src/export'
import {
  type AlertChannelKind,
  type AlertEventKind,
  deleteAlertChannel,
  listAlertConfig,
  sendTestAlert,
  updateAlertChannel,
  upsertAlertChannel,
  upsertAlertRule,
} from '../app/Guardian/alerts'
import { sweepSecurityAlerts } from '../app/Guardian/alert-sweeper'
import { recordAudit, resolveActor } from '../app/Guardian/audit'
import { generateCompliancePostureReport, postureReportToMarkdown, simulatePolicyEvaluation } from '../app/Guardian/compliance-report'
import { checkGuardianHealth, renderPrometheusMetrics } from '../app/Guardian/observability'
import { resolveRoleAccess } from '../app/Guardian/rbac'
import { buildPostgresMonthlyPartitionSql, exportAuditLogsArchive, getRetentionPolicy, pruneExpiredTelemetry } from '../app/Guardian/retention'
import { searchFleet } from '../app/Guardian/search'
import { applySecurityHeaders, computeAuditLogIntegrity, sha256Text } from '../app/Guardian/security-headers'
import {
  type ParanoiaLevel,
  addSiteExclusion,
  approveVirtualPatch,
  assignPolicyRecord,
  buildCorrelatedIncidents,
  configureMalwareBazaar,
  createPolicyRecord,
  deletePolicyRecord,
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
  listHostCommands,
  listHosts,
  listPoliciesWithAssignments,
  listQuarantineItems,
  listSignatureFeeds,
  proposeVirtualPatchesForHost,
  queueQuarantineAction,
  queueRemoteHostCommand,
  removeHost,
  revokeEnrolmentToken,
  rollbackSiteToDetection,
  rollbackVirtualPatch,
  suppressFinding,
  unassignPolicyRecord,
  unsuppressFinding,
  updatePolicyRecord,
  updateSiteGraduationChecks,
} from '../app/Guardian/operator-api'
import { getSettingsSnapshot, setSecretSetting, setSetting } from '../app/Guardian/settings'
import { validateOutboundUrl } from '../app/Guardian/url-safety'

/**
 * Operator API routes mounted under `/api/operator` (app/Routes.ts).
 * Read-only GET endpoints admit `viewer`, `auditor`, and `operator` roles (`viewer` middleware).
 * Mutations and enrolment-token inventory remain restricted to `operator`.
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

route.get('/me', async (request: any) => {
  const user = await authenticatedUser(request)
  const access = await resolveRoleAccess(user)
  return response.json({
    authenticated: Boolean(user),
    email: user?.email ?? null,
    ...access,
  })
}).middleware('auth').middleware('viewer')

// Detailed health: host counts, feed key state and the WAF controller probe.
route.get('/health', async () => {
  const { httpStatus, report } = await checkGuardianHealth()
  return response.json(report, httpStatus)
}).middleware('auth').middleware('viewer')

route.get('/metrics', () => {
  return new Response(renderPrometheusMetrics(), {
    status: 200,
    headers: {
      'Content-Type': 'text/plain; version=0.0.4; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  })
}).middleware('auth').middleware('viewer')

route.get('/overview', () => {
  return response.json(getOverviewData())
}).middleware('auth').middleware('viewer')

route.get('/search', (request: any) => {
  const q = queryParam(request, 'q') ?? ''
  const limit = queryParam(request, 'limit')
  return response.json(searchFleet(q, limit ? Number(limit) : 10))
}).middleware('auth').middleware('viewer')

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
  const format = queryParam(request, 'format')
  if (format === 'csv') {
    return new Response(detectionsToCsv(data.items), {
      status: 200,
      headers: {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': 'attachment; filename="guardian-detections.csv"',
      },
    })
  }
  if (format === 'sarif') {
    return new Response(JSON.stringify(detectionsToSarif(data.items), null, 2), {
      status: 200,
      headers: {
        'Content-Type': 'application/sarif+json; charset=utf-8',
        'Content-Disposition': 'attachment; filename="guardian-detections.sarif.json"',
      },
    })
  }
  return response.json(data)
}).middleware('auth').middleware('viewer')

route.get('/detections/{id}', (request: any) => {
  return response.json(getDetectionDetail(Number(request.params.id)))
}).middleware('auth').middleware('viewer')

route.get('/quarantine', (request: any) => {
  const hostId = queryParam(request, 'hostId')
  return response.json({
    items: listQuarantineItems({
      state: queryParam(request, 'state'),
      hostId: hostId ? Number(hostId) : undefined,
    }),
  })
}).middleware('auth').middleware('viewer')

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
}).middleware('auth').middleware('viewer')

route.get('/hosts/enrolment-tokens', () => {
  return response.json({ tokens: listEnrolmentTokens() })
}).middleware('auth').middleware('operator')

route.delete('/hosts/enrolment-tokens/{id}', async (request: any) => {
  return response.json(revokeEnrolmentToken(Number(request.params.id), await resolveActor(request)))
}).middleware('auth').middleware('operator')

route.get('/hosts/{id}', (request: any) => {
  return response.json(getHostDetail(Number(request.params.id)))
}).middleware('auth').middleware('viewer')

route.get('/hosts/{id}/commands', (request: any) => {
  const limit = queryParam(request, 'limit')
  return response.json({
    commands: listHostCommands(Number(request.params.id), limit ? Number(limit) : 30),
  })
}).middleware('auth').middleware('viewer')

route.post('/hosts/{id}/commands', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as {
    kind?: 'scan_now' | 'feed_update' | 'policy_sync'
    payload?: Record<string, unknown>
    reason?: string
  }
  const command = queueRemoteHostCommand(
    Number(request.params.id),
    {
      kind: body.kind as 'scan_now' | 'feed_update' | 'policy_sync',
      payload: body.payload,
      reason: body.reason,
    },
    await resolveActor(request),
  )
  return response.json({ command }, 201)
}).parseBody(false).middleware('auth').middleware('operator')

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
  const data = listCveExposures({
    kevOnly: queryParam(request, 'kev') === 'true',
    cveId: queryParam(request, 'cve'),
    ecosystem: queryParam(request, 'ecosystem'),
  })
  if (queryParam(request, 'format') === 'cyclonedx') {
    const flat = data.items.flatMap(exp =>
      exp.hosts.map(h => ({
        cveId: exp.cveId,
        ecosystem: exp.ecosystem,
        package: exp.package,
        installedVersion: h.installedVersion,
        fixedVersion: exp.fixedVersion,
        severity: exp.severity,
        cvss: exp.cvss,
        kev: exp.kev,
        hostName: h.hostName,
      })),
    )
    return new Response(JSON.stringify(cveExposuresToCycloneDxVex(flat), null, 2), {
      status: 200,
      headers: {
        'Content-Type': 'application/vnd.cyclonedx+json; charset=utf-8',
        'Content-Disposition': 'attachment; filename="guardian-vex.cdx.json"',
      },
    })
  }
  return response.json(data)
}).middleware('auth').middleware('viewer')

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
}).middleware('auth').middleware('viewer')

route.get('/waf/fleet', async () => {
  return response.json(await listFederatedNodes())
}).middleware('auth').middleware('viewer')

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
  const incidents = buildCorrelatedIncidents(win ? Number(win) : undefined)
  if (queryParam(request, 'format') === 'stix') {
    return new Response(JSON.stringify(incidentsToStixBundle(incidents), null, 2), {
      status: 200,
      headers: {
        'Content-Type': 'application/stix+json; version=2.1; charset=utf-8',
        'Content-Disposition': 'attachment; filename="guardian-incidents.stix.json"',
      },
    })
  }
  return response.json({ incidents })
}).middleware('auth').middleware('viewer')

route.get('/feeds', () => {
  return response.json(listSignatureFeeds())
}).middleware('auth').middleware('viewer')

route.post('/feeds/malwarebazaar', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as { enabled?: boolean, apiKey?: string, termsAccepted?: boolean }
  return response.json(await configureMalwareBazaar({
    enabled: Boolean(body.enabled),
    apiKey: body.apiKey,
    termsAccepted: body.termsAccepted,
  }, await resolveActor(request)))
}).parseBody(false).middleware('auth').middleware('operator')

route.get('/policies', () => {
  return response.json({ policies: listPoliciesWithAssignments() })
}).middleware('auth').middleware('viewer')

route.post('/policies', async (request: any) => {
  const body = await readJsonBody(request, SMALL)
  return response.json({ policy: createPolicyRecord(body, await resolveActor(request)) }, 201)
}).parseBody(false).middleware('auth').middleware('operator')

route.post('/policies/simulate', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as {
    policyId?: number
    candidate?: Record<string, unknown>
    paths?: Array<{ path: string, sizeBytes?: number }>
    findingKeys?: string[]
  }
  return response.json(simulatePolicyEvaluation(body))
}).parseBody(false).middleware('auth').middleware('viewer')

route.post('/policies/{id}/diff', async (request: any) => {
  const body = await readJsonBody(request, SMALL)
  return response.json(diffPolicyRecord(Number(request.params.id), body))
}).parseBody(false).middleware('auth').middleware('operator')

route.put('/policies/{id}', async (request: any) => {
  const body = await readJsonBody(request, SMALL)
  return response.json(updatePolicyRecord(Number(request.params.id), body, await resolveActor(request)))
}).parseBody(false).middleware('auth').middleware('operator')

route.delete('/policies/{id}', async (request: any) => {
  return response.json(deletePolicyRecord(Number(request.params.id), await resolveActor(request)))
}).middleware('auth').middleware('operator')

route.post('/policies/{id}/assign', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as { targetType?: unknown, targetValue?: unknown }
  return response.json({ policy: assignPolicyRecord(Number(request.params.id), body, await resolveActor(request)) })
}).parseBody(false).middleware('auth').middleware('operator')

route.delete('/policies/{id}/assignments/{assignmentId}', async (request: any) => {
  return response.json({ policy: unassignPolicyRecord(Number(request.params.id), Number(request.params.assignmentId), await resolveActor(request)) })
}).middleware('auth').middleware('operator')

route.get('/settings', () => {
  return response.json(getSettingsSnapshot())
}).middleware('auth').middleware('viewer')

route.patch('/settings', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as Record<string, unknown>
  const actor = await resolveActor(request)
  if (typeof body.staleHostMinutes === 'number' && body.staleHostMinutes >= 1)
    setSetting('stale_host_minutes', Math.trunc(body.staleHostMinutes), actor)
  if (typeof body.correlationWindowMinutes === 'number' && body.correlationWindowMinutes >= 1)
    setSetting('correlation_window_minutes', Math.trunc(body.correlationWindowMinutes), actor)
  if (typeof body.wafControllerUrl === 'string') {
    const trimmed = body.wafControllerUrl.trim()
    if (trimmed.length > 0)
      validateOutboundUrl(trimmed, { allowPrivateNetworks: true, fieldName: 'zig-waf controller URL' })
    setSetting('waf_controller_url', trimmed, actor)
  }
  if (typeof body.wafControllerToken === 'string')
    await setSecretSetting('waf_controller_token', body.wafControllerToken.trim(), actor)
  if (typeof body.retentionWafEventsDays === 'number' && body.retentionWafEventsDays >= 1)
    setSetting('retention_waf_events_days', Math.trunc(body.retentionWafEventsDays), actor)
  if (typeof body.retentionScansDays === 'number' && body.retentionScansDays >= 1)
    setSetting('retention_scans_days', Math.trunc(body.retentionScansDays), actor)
  if (typeof body.retentionDetectionsDays === 'number' && body.retentionDetectionsDays >= 1)
    setSetting('retention_detections_days', Math.trunc(body.retentionDetectionsDays), actor)
  if (typeof body.retentionHostCommandsDays === 'number' && body.retentionHostCommandsDays >= 1)
    setSetting('retention_host_commands_days', Math.trunc(body.retentionHostCommandsDays), actor)
  if (typeof body.retentionBatchSize === 'number' && body.retentionBatchSize >= 1)
    setSetting('retention_batch_size', Math.min(5000, Math.trunc(body.retentionBatchSize)), actor)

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
}).middleware('auth').middleware('viewer')

route.get('/audit-logs/archive', (request: any) => {
  const archive = exportAuditLogsArchive({ before: queryParam(request, 'before') })
  const digest = sha256Text(archive.ndjson)
  return new Response(archive.ndjson, {
    status: 200,
    headers: applySecurityHeaders({
      'Content-Type': 'application/x-ndjson; charset=utf-8',
      'Content-Disposition': 'attachment; filename="guardian-audit-logs.ndjson"',
      'Cache-Control': 'no-store',
      'X-Guardian-Record-Count': String(archive.count),
      'X-Guardian-Archive-SHA256': digest,
    }),
  })
}).middleware('auth').middleware('viewer')

route.get('/audit-logs/integrity', () => {
  return response.json(computeAuditLogIntegrity())
}).middleware('auth').middleware('viewer')

route.get('/retention', () => {
  const now = new Date()
  const startMonth = `${now.getUTCFullYear()}-${String(now.getUTCMonth() + 1).padStart(2, '0')}`
  return response.json({
    policy: getRetentionPolicy(),
    postgresPartitions: buildPostgresMonthlyPartitionSql({ table: 'waf_events', startMonth, months: 3 }),
  })
}).middleware('auth').middleware('viewer')

route.post('/retention/prune', async (request: any) => {
  const result = pruneExpiredTelemetry({ actor: await resolveActor(request) })
  return response.json(result)
}).middleware('auth').middleware('operator')

route.get('/reports/posture', (request: any) => {
  const report = generateCompliancePostureReport()
  if (queryParam(request, 'format') === 'markdown') {
    return new Response(postureReportToMarkdown(report), {
      status: 200,
      headers: {
        'Content-Type': 'text/markdown; charset=utf-8',
        'Content-Disposition': 'attachment; filename="guardian-posture-report.md"',
      },
    })
  }
  return response.json(report)
}).middleware('auth').middleware('viewer')

route.get('/alerts', () => {
  return response.json(listAlertConfig())
}).middleware('auth').middleware('viewer')

route.post('/alerts/channels', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as {
    id?: string
    name: string
    kind: AlertChannelKind
    enabled?: boolean
    url?: string
    secret?: string
    emailTo?: string
  }
  return response.json({ channel: upsertAlertChannel(body, await resolveActor(request)) }, 201)
}).parseBody(false).middleware('auth').middleware('operator')

route.patch('/alerts/channels/{id}', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as {
    enabled?: boolean
    name?: string
    url?: string
    secret?: string
    emailTo?: string
  }
  return response.json({ channel: updateAlertChannel(String(request.params.id), body, await resolveActor(request)) })
}).parseBody(false).middleware('auth').middleware('operator')

route.delete('/alerts/channels/{id}', async (request: any) => {
  return response.json(deleteAlertChannel(String(request.params.id), await resolveActor(request)))
}).middleware('auth').middleware('operator')

route.post('/alerts/channels/{id}/test', async (request: any) => {
  const delivery = await sendTestAlert(String(request.params.id), await resolveActor(request))
  return response.json({ delivery })
}).middleware('auth').middleware('operator')

route.post('/alerts/rules', async (request: any) => {
  const body = await readJsonBody(request, SMALL) as {
    id?: string
    name: string
    enabled?: boolean
    eventKinds: AlertEventKind[]
    minSeverity: 'info' | 'low' | 'medium' | 'high' | 'critical'
    cooldownMinutes?: number
    channelIds?: string[]
  }
  return response.json({ rule: upsertAlertRule(body, await resolveActor(request)) }, 201)
}).parseBody(false).middleware('auth').middleware('operator')

route.post('/alerts/sweep', async (request: any) => {
  const actor = await resolveActor(request)
  const summary = await sweepSecurityAlerts()
  recordAudit({
    actor,
    action: 'alerts.sweep.triggered',
    targetType: 'alerts',
    targetId: 'sweeper',
    metadata: {
      staleHostsFound: summary.staleHostsFound,
      incidentsEvaluated: summary.incidentsEvaluated,
      deliveries: summary.deliveries.length,
    },
  })
  return response.json(summary)
}).middleware('auth').middleware('operator')
