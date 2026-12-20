/**
 * Operational telemetry for Guardian (#53):
 * - `GET /api/health`: a public readiness probe. It pings the database and
 *   reports only `ok` or `unhealthy`, so a load balancer or anyone on the
 *   internet can call it at any rate without reaching other systems or
 *   learning anything about the fleet.
 * - `GET /api/operator/health`: the detailed report for signed-in viewers,
 *   with host counts, feed key state and the WAF controller probe.
 * - `GET /api/operator/metrics`: Prometheus text exposition.
 */
import { raw } from '@stacksjs/query-builder'
import { getOverviewData } from './operator-api'
import { isHostStale, parseUtcMs } from './risk-score'
import { getSetting } from './settings'
import { createFederatedWafClient } from './waf-federation'

export interface HealthCheckOptions {
  nowMs?: number
  dbProbe?: () => number | Promise<number>
  fetchImpl?: typeof fetch
  wafTimeoutMs?: number
  /** How long a controller probe result is reused. Defaults to 30 seconds. */
  wafProbeCacheMs?: number
}

export interface GuardianReadiness {
  status: 'ok' | 'unhealthy'
  timestamp: string
}

export interface GuardianHealthReport {
  status: 'ok' | 'degraded' | 'unhealthy'
  timestamp: string
  checks: {
    database: {
      ok: boolean
      latencyMs: number
      error?: string
    }
    feedKey: {
      configured: boolean
      status: 'configured' | 'unconfigured'
    }
    hosts: {
      total: number
      stale: number
      staleThresholdMinutes: number
    }
    wafController: {
      configured: boolean
      reachable: boolean | null
      status: 'unconfigured' | 'ok' | 'unreachable'
      httpStatus?: number
      error?: string
    }
  }
}

function defaultDbProbe(): number {
  const start = performance.now()
  db.selectFrom('hosts').select(['id']).limit(1).get()
  return Math.round((performance.now() - start) * 100) / 100
}

/** Public readiness: the database answers or it does not. Nothing else is touched or reported. */
export async function checkGuardianReadiness(options: Pick<HealthCheckOptions, 'nowMs' | 'dbProbe'> = {}): Promise<{
  httpStatus: 200 | 503
  report: GuardianReadiness
}> {
  const timestamp = new Date(options.nowMs ?? Date.now()).toISOString()
  try {
    await (options.dbProbe ?? defaultDbProbe)()
    return { httpStatus: 200, report: { status: 'ok', timestamp } }
  }
  catch {
    return { httpStatus: 503, report: { status: 'unhealthy', timestamp } }
  }
}

type WafCheck = GuardianHealthReport['checks']['wafController']

const wafProbeCache = new Map<string, { atMs: number, result: WafCheck }>()

async function probeWafController(wafUrl: string, options: HealthCheckOptions, nowMs: number): Promise<WafCheck> {
  const cacheMs = options.wafProbeCacheMs ?? 30_000
  const cached = wafProbeCache.get(wafUrl)
  if (cached && cacheMs > 0 && nowMs - cached.atMs < cacheMs)
    return cached.result

  let result: WafCheck
  try {
    // The generated client owns the contract's path (/api/v1/health) and
    // the pinned transport; a hand-built URL here had drifted from both.
    const client = await createFederatedWafClient({ baseUrl: wafUrl, fetchImpl: options.fetchImpl, timeoutMs: options.wafTimeoutMs ?? 2_000 })
    if (!client)
      return { configured: false, reachable: null, status: 'unconfigured' }
    await client.health()
    result = { configured: true, reachable: true, status: 'ok', httpStatus: 200 }
  }
  catch (err) {
    const httpStatus = typeof (err as { status?: unknown }).status === 'number' ? (err as { status: number }).status : undefined
    result = {
      configured: true,
      reachable: false,
      status: 'unreachable',
      ...(httpStatus !== undefined ? { httpStatus } : {}),
      error: err instanceof Error ? err.message : 'Controller probe failed',
    }
  }
  wafProbeCache.set(wafUrl, { atMs: nowMs, result })
  return result
}

/** Fleet counts the report needs, read column by column rather than through the full overview. */
function fleetHealthCounts(nowMs: number): { totalHosts: number, staleHosts: number, staleThresholdMinutes: number, feedRecordsEnabled: boolean } {
  const staleThresholdMinutes = getSetting('stale_host_minutes')
  const hosts = db.selectFrom('hosts').select(['enrolment_state', 'last_seen_at']).get() as Array<{ enrolment_state?: string, last_seen_at?: string | null }>
  let staleHosts = 0
  for (const h of hosts) {
    if (String(h.enrolment_state ?? 'active') === 'revoked')
      continue
    if (isHostStale(h.last_seen_at ? String(h.last_seen_at) : null, staleThresholdMinutes, nowMs).stale)
      staleHosts++
  }
  const feeds = db.selectFrom('signature_feeds').select(['enabled']).get() as Array<{ enabled?: boolean | number }>
  return {
    totalHosts: hosts.length,
    staleHosts,
    staleThresholdMinutes,
    feedRecordsEnabled: feeds.some(f => f.enabled === true || f.enabled === 1),
  }
}

/** Detailed health for signed-in viewers. */
export async function checkGuardianHealth(options: HealthCheckOptions = {}): Promise<{
  httpStatus: 200 | 503
  report: GuardianHealthReport
}> {
  const nowMs = options.nowMs ?? Date.now()
  const timestamp = new Date(nowMs).toISOString()

  let dbOk = true
  let dbLatencyMs = 0
  let dbError: string | undefined
  try {
    dbLatencyMs = await (options.dbProbe ?? defaultDbProbe)()
  }
  catch (err) {
    dbOk = false
    dbError = err instanceof Error ? err.message : 'Database connectivity check failed'
  }

  const envFeedKey = (process.env.GUARDIAN_FEED_PUBLIC_KEY ?? process.env.ZAV_FEED_PUBLIC_KEY ?? '').trim()
  let hasFeedRecords = false
  let totalHosts = 0
  let staleHosts = 0
  let staleThresholdMinutes = 30
  let wafUrl = ''

  if (dbOk) {
    try {
      const counts = fleetHealthCounts(nowMs)
      totalHosts = counts.totalHosts
      staleHosts = counts.staleHosts
      staleThresholdMinutes = counts.staleThresholdMinutes
      hasFeedRecords = counts.feedRecordsEnabled
      wafUrl = getSetting('waf_controller_url').trim()
    }
    catch (err) {
      dbOk = false
      dbError = err instanceof Error ? err.message : 'Database schema readiness check failed'
    }
  }

  const feedConfigured = envFeedKey.length > 0 || hasFeedRecords

  const wafCheck: WafCheck = dbOk && wafUrl.length > 0
    ? await probeWafController(wafUrl, options, nowMs)
    : { configured: false, reachable: null, status: 'unconfigured' }

  const degraded = dbOk && ((wafCheck.configured && !wafCheck.reachable) || staleHosts > 0)
  const status: GuardianHealthReport['status'] = !dbOk
    ? 'unhealthy'
    : degraded
      ? 'degraded'
      : 'ok'

  return {
    httpStatus: dbOk ? 200 : 503,
    report: {
      status,
      timestamp,
      checks: {
        database: {
          ok: dbOk,
          latencyMs: dbLatencyMs,
          ...(dbError ? { error: dbError } : {}),
        },
        feedKey: {
          configured: feedConfigured,
          status: feedConfigured ? 'configured' : 'unconfigured',
        },
        hosts: {
          total: totalHosts,
          stale: staleHosts,
          staleThresholdMinutes,
        },
        wafController: wafCheck,
      },
    },
  }
}

function escapePromLabel(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n')
}

function promLabels(labels: Record<string, string>): string {
  const parts = Object.entries(labels).map(([k, v]) => `${k}="${escapePromLabel(v)}"`)
  return parts.length > 0 ? `{${parts.join(',')}}` : ''
}

/**
 * Render Prometheus text exposition format (version 0.0.4) covering fleet posture, hosts,
 * detections, quarantine, CVE exposures, WAF events, and signature feed freshness.
 */
export function renderPrometheusMetrics(nowMs = Date.now()): string {
  const overview = getOverviewData(nowMs)
  // Counted by the database, so a scrape costs one row per label set, not one per event.
  const detections = db.selectFrom('detections').selectRaw(raw`severity, source, count(*) AS n`).groupBy('severity', 'source').get() as Array<{ severity?: string | null, source?: string | null, n: number | string }>
  const exposures = db.selectFrom('cve_exposures').selectRaw(raw`kev, count(*) AS n`).groupBy('kev').get() as Array<{ kev?: boolean | number | null, n: number | string }>
  const wafEvents = db.selectFrom('waf_events').selectRaw(raw`action, count(*) AS n`).groupBy('action').get() as Array<{ action?: string | null, n: number | string }>
  const feeds = db.selectFrom('signature_feeds').selectAll().get() as Array<Record<string, unknown>>

  const lines: string[] = []

  lines.push('# HELP guardian_fleet_score Current Guardian fleet posture score (0-100).')
  lines.push('# TYPE guardian_fleet_score gauge')
  lines.push(`guardian_fleet_score ${overview.fleetScore}`)

  lines.push('# HELP guardian_hosts_total Enrolled Guardian hosts partitioned by risk state.')
  lines.push('# TYPE guardian_hosts_total gauge')
  for (const state of ['healthy', 'attention', 'critical', 'stale', 'revoked'] as const)
    lines.push(`guardian_hosts_total${promLabels({ state })} ${overview.hostStates[state]}`)

  lines.push('# HELP guardian_detections_total Recorded malware detections partitioned by severity and source.')
  lines.push('# TYPE guardian_detections_total gauge')
  const detCounts = new Map<string, { severity: string, source: string, count: number }>()
  for (const d of detections) {
    const severity = String(d.severity ?? 'unknown')
    const source = String(d.source ?? 'unknown')
    const key = `${severity}\u0000${source}`
    const existing = detCounts.get(key)
    if (existing)
      existing.count += Number(d.n)
    else
      detCounts.set(key, { severity, source, count: Number(d.n) })
  }
  if (detCounts.size === 0) {
    lines.push(`guardian_detections_total${promLabels({ severity: 'none', source: 'none' })} 0`)
  }
  else {
    for (const entry of detCounts.values())
      lines.push(`guardian_detections_total${promLabels({ severity: entry.severity, source: entry.source })} ${entry.count}`)
  }

  lines.push('# HELP guardian_quarantine_held Files currently held in Guardian quarantine across the fleet.')
  lines.push('# TYPE guardian_quarantine_held gauge')
  lines.push(`guardian_quarantine_held ${overview.heldQuarantine}`)

  lines.push('# HELP guardian_cve_exposures_total Open CVE exposures partitioned by CISA KEV membership.')
  lines.push('# TYPE guardian_cve_exposures_total gauge')
  let kevTrue = 0
  let kevFalse = 0
  for (const e of exposures) {
    if (e.kev === true || e.kev === 1)
      kevTrue += Number(e.n)
    else
      kevFalse += Number(e.n)
  }
  lines.push(`guardian_cve_exposures_total${promLabels({ kev: 'true' })} ${kevTrue}`)
  lines.push(`guardian_cve_exposures_total${promLabels({ kev: 'false' })} ${kevFalse}`)

  lines.push('# HELP guardian_waf_events_total Recorded WAF events partitioned by enforcement action.')
  lines.push('# TYPE guardian_waf_events_total gauge')
  const wafCounts = new Map<string, number>([['blocked', 0], ['logged', 0]])
  for (const w of wafEvents) {
    const action = String(w.action ?? 'logged')
    wafCounts.set(action, (wafCounts.get(action) ?? 0) + Number(w.n))
  }
  for (const [action, count] of wafCounts.entries())
    lines.push(`guardian_waf_events_total${promLabels({ action })} ${count}`)

  lines.push('# HELP guardian_feed_age_seconds Age in seconds since each signature feed was last updated.')
  lines.push('# TYPE guardian_feed_age_seconds gauge')
  for (const f of feeds) {
    const kind = String(f.source ?? 'unknown')
    const name = String(f.name ?? kind)
    const updatedMs = parseUtcMs(f.last_updated_at ? String(f.last_updated_at) : null)
    const ageSeconds = Number.isFinite(updatedMs) ? Math.max(0, Math.round((nowMs - updatedMs) / 1000)) : -1
    lines.push(`guardian_feed_age_seconds${promLabels({ kind, name })} ${ageSeconds}`)
  }

  return `${lines.join('\n')}\n`
}
