/**
 * Operational telemetry for Guardian: `/api/health` readiness probe and Prometheus
 * text-format `/api/operator/metrics` exposition (#53).
 */
import { getOverviewData } from './operator-api'
import { parseUtcMs } from './risk-score'
import { getSetting } from './settings'

export interface HealthCheckOptions {
  nowMs?: number
  dbProbe?: () => number | Promise<number>
  fetchImpl?: typeof fetch
  wafTimeoutMs?: number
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
      const overview = getOverviewData(nowMs)
      totalHosts = overview.totalHosts
      staleHosts = overview.hostStates.stale
      hasFeedRecords = overview.feedAges.some(f => f.enabled)
      staleThresholdMinutes = getSetting('stale_host_minutes')
      wafUrl = getSetting('waf_controller_url').trim()
    }
    catch (err) {
      dbOk = false
      dbError = err instanceof Error ? err.message : 'Database schema readiness check failed'
    }
  }

  const feedConfigured = envFeedKey.length > 0 || hasFeedRecords

  let wafCheck: GuardianHealthReport['checks']['wafController'] = {
    configured: false,
    reachable: null,
    status: 'unconfigured',
  }

  if (dbOk && wafUrl.length > 0) {
    const fetchFn = options.fetchImpl ?? fetch
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), options.wafTimeoutMs ?? 2_000)
    try {
      const target = `${wafUrl.replace(/\/+$/, '')}/v1/fleet/health`
      const res = await fetchFn(target, { method: 'GET', signal: controller.signal })
      wafCheck = {
        configured: true,
        reachable: res.ok,
        status: res.ok ? 'ok' : 'unreachable',
        httpStatus: res.status,
      }
    }
    catch (err) {
      wafCheck = {
        configured: true,
        reachable: false,
        status: 'unreachable',
        error: err instanceof Error ? err.message : 'Controller probe failed',
      }
    }
    finally {
      clearTimeout(timer)
    }
  }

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
  const detections = db.selectFrom('detections').select(['severity', 'source']).get() as Array<{ severity?: string, source?: string }>
  const exposures = db.selectFrom('cve_exposures').select(['kev']).get() as Array<{ kev?: boolean | number }>
  const wafEvents = db.selectFrom('waf_events').select(['action']).get() as Array<{ action?: string }>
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
      existing.count++
    else
      detCounts.set(key, { severity, source, count: 1 })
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
  const kevTrue = exposures.filter(e => e.kev === true || e.kev === 1).length
  const kevFalse = exposures.length - kevTrue
  lines.push(`guardian_cve_exposures_total${promLabels({ kev: 'true' })} ${kevTrue}`)
  lines.push(`guardian_cve_exposures_total${promLabels({ kev: 'false' })} ${kevFalse}`)

  lines.push('# HELP guardian_waf_events_total Recorded WAF events partitioned by enforcement action.')
  lines.push('# TYPE guardian_waf_events_total gauge')
  const wafCounts = new Map<string, number>([['blocked', 0], ['logged', 0]])
  for (const w of wafEvents) {
    const action = String(w.action ?? 'logged')
    wafCounts.set(action, (wafCounts.get(action) ?? 0) + 1)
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
