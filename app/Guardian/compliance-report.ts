/**
 * Compliance executive posture reporting (JSON + Markdown) and policy dry-run simulator (#62).
 */
import { HttpError } from '@stacksjs/error-handling'
import {
  type GuardianPolicy,
  defaultPolicy,
  isFindingSuppressed,
  parsePolicy,
  POLICY_LIMITS,
  shouldExcludePath,
} from '../../packages/core/src/policy'
import { listAuditLogs } from './audit'
import { getOverviewData, getWafOverview, listCveExposures, listHosts, listQuarantineItems, policyFromRequest } from './operator-api'
import { isFindingOpen, parseUtcMs } from './risk-score'

export interface CompliancePostureReport {
  generatedAt: string
  fleetScore: number
  hosts: {
    total: number
    active: number
    healthy: number
    attention: number
    critical: number
    stale: number
    revoked: number
    realtimeCoveragePct: number
  }
  vulnerabilities: {
    totalExposures: number
    kevCount: number
    overdueKevCount: number
    overdueKevs: Array<{ cveId: string, package: string, kevDueDate: string, hostsAffected: number }>
    virtualPatchesRolledOut: number
  }
  findings: {
    openCritical: number
    openHigh: number
    activeSuppressions: number
    expiredSuppressions: number
    suppressionAudit: Array<{
      findingKey: string
      title: string
      reason: string | null
      suppressedBy: string | null
      expiresAt: string | null
      expired: boolean
    }>
  }
  waf: {
    totalSites: number
    blockingSites: number
    detectionOnlySites: number
    blockingCoveragePct: number
    blocked24h: number
  }
  quarantine: {
    held: number
    restored: number
    deleted: number
  }
  feeds: Array<{
    name: string
    source: string
    version: string | null
    enabled: boolean
    ageHours: number | null
  }>
  recentAuditActions: Array<{
    createdAt: string
    actor: string
    action: string
    targetType: string
    targetId: string
  }>
}

export function generateCompliancePostureReport(nowMs = Date.now()): CompliancePostureReport {
  const overview = getOverviewData(nowMs)
  const hosts = listHosts(nowMs)
  const activeHosts = hosts.filter(h => h.enrolmentState !== 'revoked')
  const realtimeOn = activeHosts.filter(h => h.protection.realtime === true).length
  const realtimeCoveragePct = activeHosts.length > 0 ? Math.round((realtimeOn / activeHosts.length) * 100) : 100

  const cveData = listCveExposures()
  const overdueKevs = cveData.items
    .filter((c) => {
      if (!c.kev || !c.kevDueDate)
        return false
      const dueMs = Date.parse(`${c.kevDueDate}T23:59:59Z`)
      return Number.isFinite(dueMs) && dueMs < nowMs
    })
    .map(c => ({
      cveId: c.cveId,
      package: c.package,
      kevDueDate: c.kevDueDate!,
      hostsAffected: c.hostsAffected,
    }))

  const rawFindings = db.selectFrom('findings').selectAll().get() as Array<Record<string, unknown>>
  let openCritical = 0
  let openHigh = 0
  let activeSuppressions = 0
  let expiredSuppressions = 0
  const suppressionAudit: CompliancePostureReport['findings']['suppressionAudit'] = []

  for (const f of rawFindings) {
    const isSup = f.suppressed === true || f.suppressed === 1
    const expStr = f.suppression_expires_at ? String(f.suppression_expires_at) : null
    const expMs = parseUtcMs(expStr)
    const isExpired = isSup && Number.isFinite(expMs) && expMs <= nowMs

    if (isSup) {
      if (isExpired)
        expiredSuppressions++
      else
        activeSuppressions++
      suppressionAudit.push({
        findingKey: String(f.finding_key),
        title: String(f.title),
        reason: f.suppression_reason ? String(f.suppression_reason) : null,
        suppressedBy: f.suppressed_by ? String(f.suppressed_by) : null,
        expiresAt: expStr,
        expired: isExpired,
      })
    }

    if (isFindingOpen(f, nowMs)) {
      if (String(f.severity) === 'critical')
        openCritical++
      else if (String(f.severity) === 'high')
        openHigh++
    }
  }

  const waf = getWafOverview()
  const blockingSites = waf.sites.filter(s => s.mode === 'blocking').length
  const totalSites = waf.sites.length
  const blockingCoveragePct = totalSites > 0 ? Math.round((blockingSites / totalSites) * 100) : 0

  const quarantine = listQuarantineItems()
  const recentLogs = listAuditLogs({ limit: 15 })

  return {
    generatedAt: new Date(nowMs).toISOString(),
    fleetScore: overview.fleetScore,
    hosts: {
      total: hosts.length,
      active: activeHosts.length,
      healthy: overview.hostStates.healthy,
      attention: overview.hostStates.attention,
      critical: overview.hostStates.critical,
      stale: overview.hostStates.stale,
      revoked: overview.hostStates.revoked,
      realtimeCoveragePct,
    },
    vulnerabilities: {
      totalExposures: cveData.items.length,
      kevCount: cveData.items.filter(c => c.kev).length,
      overdueKevCount: overdueKevs.length,
      overdueKevs,
      virtualPatchesRolledOut: cveData.virtualPatches.filter(p => p.status === 'rolled_out').length,
    },
    findings: {
      openCritical,
      openHigh,
      activeSuppressions,
      expiredSuppressions,
      suppressionAudit,
    },
    waf: {
      totalSites,
      blockingSites,
      detectionOnlySites: totalSites - blockingSites,
      blockingCoveragePct,
      blocked24h: overview.wafBlocked24h,
    },
    quarantine: {
      held: quarantine.filter(q => q.state === 'held').length,
      restored: quarantine.filter(q => q.state === 'restored').length,
      deleted: quarantine.filter(q => q.state === 'deleted').length,
    },
    feeds: overview.feedAges.map(f => ({
      name: f.name,
      source: f.source,
      version: f.version,
      enabled: f.enabled,
      ageHours: f.ageHours,
    })),
    recentAuditActions: recentLogs.map(l => ({
      createdAt: l.createdAt ?? '',
      actor: l.actor,
      action: l.action,
      targetType: l.targetType,
      targetId: l.targetId,
    })),
  }
}

/** Render a clean Markdown security posture report suitable for SOC2 / ISO-27001 evidence. */
export function postureReportToMarkdown(report: CompliancePostureReport): string {
  const lines: string[] = [
    '# Guardian Security Posture Report',
    '',
    `- Generated at: \`${report.generatedAt}\``,
    `- Fleet posture score: **${report.fleetScore}/100**`,
    `- Active hosts: **${report.hosts.active}** (${report.hosts.healthy} healthy, ${report.hosts.attention} attention, ${report.hosts.critical} critical, ${report.hosts.stale} stale, ${report.hosts.revoked} revoked)`,
    `- Real-time protection coverage: **${report.hosts.realtimeCoveragePct}%**`,
    '',
    '## Vulnerability and CISA KEV SLA Status',
    '',
    `- Distinct CVE exposures: **${report.vulnerabilities.totalExposures}**`,
    `- CISA KEV exposures: **${report.vulnerabilities.kevCount}** (overdue SLA: **${report.vulnerabilities.overdueKevCount}**)`,
    `- Active WAF virtual patches: **${report.vulnerabilities.virtualPatchesRolledOut}**`,
  ]

  if (report.vulnerabilities.overdueKevs.length > 0) {
    lines.push('', '| CVE | Package | Due Date | Hosts Affected |', '|---|---|---|---|')
    for (const k of report.vulnerabilities.overdueKevs)
      lines.push(`| ${k.cveId} | ${k.package} | ${k.kevDueDate} | ${k.hostsAffected} |`)
  }

  lines.push(
    '',
    '## Host Findings and Suppressions',
    '',
    `- Open critical findings: **${report.findings.openCritical}**`,
    `- Open high findings: **${report.findings.openHigh}**`,
    `- Active suppressions: **${report.findings.activeSuppressions}** (expired: **${report.findings.expiredSuppressions}**)`,
    '',
    '## Web Application Firewall Coverage',
    '',
    `- Managed sites: **${report.waf.totalSites}** (${report.waf.blockingSites} blocking, ${report.waf.detectionOnlySites} detection-only, **${report.waf.blockingCoveragePct}%** blocking coverage)`,
    `- Blocked requests (24h): **${report.waf.blocked24h}**`,
    '',
    '## Quarantine Vault Inventory',
    '',
    `- Held: **${report.quarantine.held}** | Restored: **${report.quarantine.restored}** | Deleted: **${report.quarantine.deleted}**`,
    '',
    '## Signature Feed Freshness',
    '',
  )

  if (report.feeds.length === 0) {
    lines.push('- No signature feeds registered.')
  }
  else {
    for (const f of report.feeds)
      lines.push(`- ${f.name} (${f.source}): version \`${f.version ?? 'n/a'}\`, ${f.enabled ? 'enabled' : 'disabled'}, age ${f.ageHours === null ? 'unknown' : `${f.ageHours}h`}`)
  }

  lines.push('', '## Recent Operator Audit Trail', '')
  if (report.recentAuditActions.length === 0) {
    lines.push('- No recent operator actions recorded.')
  }
  else {
    for (const a of report.recentAuditActions.slice(0, 10))
      lines.push(`- \`${a.createdAt}\` | **${a.actor}** | \`${a.action}\` on \`${a.targetType}:${a.targetId}\``)
  }

  return `${lines.join('\n')}\n`
}

export interface PolicySimulationInput {
  policyId?: number
  candidate?: Record<string, unknown>
  paths?: Array<{ path: string, sizeBytes?: number }>
  findingKeys?: string[]
}

/** How much one simulation may ask about. */
export const SIMULATION_LIMITS = { paths: 500, findingKeys: 500 } as const

/**
 * A simulation request read from a body, or 422 naming what is wrong. Only the fields below are
 * taken: in particular the time to evaluate suppressions at is the server's, not the caller's.
 */
export function readPolicySimulationInput(body: unknown): PolicySimulationInput {
  if (!body || typeof body !== 'object' || Array.isArray(body))
    throw new HttpError(422, 'The body must be a JSON object.')
  const raw = body as Record<string, unknown>
  const errors: string[] = []
  const input: PolicySimulationInput = {}

  if (raw.policyId !== undefined) {
    if (!Number.isSafeInteger(raw.policyId) || (raw.policyId as number) < 1)
      errors.push('policyId must be a whole number of at least 1')
    else input.policyId = raw.policyId as number
  }
  if (raw.candidate !== undefined) {
    if (!raw.candidate || typeof raw.candidate !== 'object' || Array.isArray(raw.candidate))
      errors.push('candidate must be an object')
    else input.candidate = raw.candidate as Record<string, unknown>
  }
  if (raw.paths !== undefined) {
    if (!Array.isArray(raw.paths)) {
      errors.push('paths must be an array')
    }
    else if (raw.paths.length > SIMULATION_LIMITS.paths) {
      errors.push(`paths may list at most ${SIMULATION_LIMITS.paths} entries`)
    }
    else {
      input.paths = []
      raw.paths.forEach((item, i) => {
        const entry = item as { path?: unknown, sizeBytes?: unknown } | null
        const pathOk = entry && typeof entry === 'object' && typeof entry.path === 'string' && entry.path.length > 0 && entry.path.length <= POLICY_LIMITS.pathLength
        const sizeOk = !entry || entry.sizeBytes === undefined || (typeof entry.sizeBytes === 'number' && Number.isFinite(entry.sizeBytes) && entry.sizeBytes >= 0)
        if (!pathOk)
          errors.push(`paths[${i}].path must be a string of 1 to ${POLICY_LIMITS.pathLength} characters`)
        else if (!sizeOk)
          errors.push(`paths[${i}].sizeBytes must be a number of at least 0`)
        else input.paths!.push({ path: entry.path as string, ...(entry.sizeBytes === undefined ? {} : { sizeBytes: entry.sizeBytes as number }) })
      })
    }
  }
  if (raw.findingKeys !== undefined) {
    if (!Array.isArray(raw.findingKeys) || raw.findingKeys.some(k => typeof k !== 'string' || k.length === 0 || k.length > POLICY_LIMITS.findingKeyLength))
      errors.push(`findingKeys must be an array of strings of 1 to ${POLICY_LIMITS.findingKeyLength} characters`)
    else if (raw.findingKeys.length > SIMULATION_LIMITS.findingKeys)
      errors.push(`findingKeys may list at most ${SIMULATION_LIMITS.findingKeys} entries`)
    else input.findingKeys = raw.findingKeys as string[]
  }
  if (errors.length > 0)
    throw new HttpError(422, errors.join('; '))
  return input
}

export interface PolicySimulationResult {
  policyName: string
  failClosed: boolean
  maxFileSizeBytes: number
  pathResults: Array<{
    path: string
    sizeBytes: number | null
    excluded: boolean
    exceedsMaxSize: boolean
    decision: 'scan' | 'skip_excluded' | 'skip_too_large'
  }>
  findingResults: Array<{
    findingKey: string
    suppressed: boolean
    expired: boolean
    reason: string | null
    expiresAt: string | null
  }>
}

function loadSavedPolicyById(policyId: number): GuardianPolicy {
  const row = db.selectFrom('policies').selectAll().where('id', '=', policyId).first() as Record<string, unknown> | undefined
  if (!row)
    throw new HttpError(404, 'Policy not found')
  const parseField = <T>(raw: unknown, fallback: T): T => {
    if (!raw)
      return fallback
    if (typeof raw === 'object')
      return raw as T
    try {
      return JSON.parse(String(raw)) as T
    }
    catch {
      return fallback
    }
  }
  try {
    return parsePolicy({
      name: String(row.name),
      description: row.description ? String(row.description) : undefined,
      failClosed: row.fail_closed === true || row.fail_closed === 1,
      exclusions: parseField(row.exclusions, []),
      limits: parseField(row.limits, {}),
      surfaces: parseField(row.surfaces, {}),
      suppressions: parseField(row.suppressions, []),
    })
  }
  catch (error) {
    // Saved before a rule it now breaks: say so, so it can be corrected, rather than fail.
    throw new HttpError(422, `The saved policy cannot be simulated: ${error instanceof Error ? error.message : String(error)}`)
  }
}

/** Dry-run sample paths and finding keys against a saved or candidate policy before rollout (#62). */
export function simulatePolicyEvaluation(input: PolicySimulationInput, nowMs = Date.now()): PolicySimulationResult {
  let policy: GuardianPolicy
  if (typeof input.policyId === 'number' && Number.isFinite(input.policyId)) {
    const saved = loadSavedPolicyById(input.policyId)
    policy = input.candidate ? policyFromRequest({ ...saved, ...input.candidate }) : saved
  }
  else if (input.candidate) {
    policy = policyFromRequest(input.candidate)
  }
  else {
    policy = defaultPolicy()
  }

  const maxFileSizeBytes = policy.limits.maxFileSize

  const pathResults = (input.paths ?? []).map((item) => {
    const filePath = String(item.path)
    const sizeBytes = typeof item.sizeBytes === 'number' && Number.isFinite(item.sizeBytes) ? item.sizeBytes : null
    const excluded = shouldExcludePath(filePath, policy)
    const exceedsMaxSize = sizeBytes !== null && sizeBytes > maxFileSizeBytes
    const decision: 'scan' | 'skip_excluded' | 'skip_too_large' = excluded
      ? 'skip_excluded'
      : exceedsMaxSize
        ? 'skip_too_large'
        : 'scan'
    return { path: filePath, sizeBytes, excluded, exceedsMaxSize, decision }
  })

  const findingResults = (input.findingKeys ?? []).map((key) => {
    const match = policy.suppressions.find(s => s.findingKey === key)
    const suppressed = isFindingSuppressed(key, policy, nowMs)
    const expired = Boolean(match && !suppressed)
    return {
      findingKey: key,
      suppressed,
      expired,
      reason: match?.reason ?? null,
      expiresAt: match?.expiresAt ?? null,
    }
  })

  return {
    policyName: policy.name,
    failClosed: policy.failClosed,
    maxFileSizeBytes,
    pathResults,
    findingResults,
  }
}
