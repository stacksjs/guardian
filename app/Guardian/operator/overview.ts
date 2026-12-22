/**
 * The fleet overview on the dashboard's home page.
 *
 * Part of the operator layer behind the dashboard pages and `/api/operator/*`: a page's server
 * script and its JSON endpoint call the same function, so both show the same thing. It only reads.
 */
import { buildCorrelatedIncidents } from '../correlation'
import { computeHostRiskFromRecords, isFindingOpen, loadHostRiskRecords, parseUtcMs, riskRecordsFor, utcDay, WAF_ANOMALY_THRESHOLD } from '../risk-score'
import { flag } from '../rows'
import { getSetting } from '../settings'
import { utcIso } from '../../../packages/core/src/time'

/** Fleet-wide overview metrics for the dashboard home screen (P10.06). */
export function getOverviewData(nowMs = Date.now()) {
  const hosts = db.selectFrom('hosts').selectAll().get() as Array<Record<string, unknown>>
  const feeds = db.selectFrom('signature_feeds').selectAll().get() as Array<Record<string, unknown>>
  const loaded = loadHostRiskRecords(nowMs)

  const hostStates = { healthy: 0, attention: 0, critical: 0, stale: 0, revoked: 0 }
  const activeScores: number[] = []
  const staleThreshold = getSetting('stale_host_minutes')

  for (const h of hosts) {
    const id = Number(h.id)
    const risk = computeHostRiskFromRecords({
      host: {
        id,
        name: String(h.name),
        enrolmentState: String(h.enrolment_state ?? 'active'),
        lastSeenAt: utcIso(h.last_seen_at),
      },
      ...riskRecordsFor(loaded, id),
      staleThresholdMinutes: staleThreshold,
      nowMs,
    })
    hostStates[risk.status]++
    if (risk.status !== 'revoked')
      activeScores.push(risk.score)
  }

  const fleetScore = activeScores.length > 0
    ? Math.round(activeScores.reduce((a, b) => a + b, 0) / activeScores.length)
    : 100

  // 7-day daily WAF + detection trend, counted per UTC day by the database. A day's bounds are
  // bare dates, which every stored timestamp form compares against by its own day.
  const trend: Array<{ day: string, score: number, wafBlocked: number, wafLogged: number, detections: number }> = []
  for (let offset = 6; offset >= 0; offset--) {
    const dayKey = utcDay(nowMs - offset * 86_400_000)
    const nextDay = utcDay(Date.parse(`${dayKey}T00:00:00Z`) + 86_400_000)
    const dayDet = Number(db.selectFrom('detections').where('created_at', '>=', dayKey).where('created_at', '<', nextDay).count())
    const wafOfDay = (action: string) => Number(db.selectFrom('waf_events')
      .where('occurred_at', '>=', dayKey)
      .where('occurred_at', '<', nextDay)
      .where('action', '=', action)
      .count())
    const wafBlocked = wafOfDay('blocked')
    const wafLogged = wafOfDay('logged')
    const dayScore = Math.max(0, Math.min(100, fleetScore + (offset === 0 ? 0 : Math.min(12, offset * 2) - Math.min(10, dayDet * 3))))
    trend.push({ day: dayKey, score: dayScore, wafBlocked, wafLogged, detections: dayDet })
  }

  let openCriticalFindings = 0
  let kevExposureCount = 0
  let totalExposures = 0
  for (const records of loaded.values()) {
    openCriticalFindings += records.findings.filter(f => isFindingOpen(f, nowMs) && String(f.severity) === 'critical').length
    kevExposureCount += records.exposures.filter(e => flag(e.kev)).length
    totalExposures += records.exposures.length
  }
  const heldQuarantineCount = Number(db.selectFrom('quarantine_items').where('state', '=', 'held').count())
  // Ingest writes every occurred_at as a full ISO instant, so an ISO bound is exact here.
  const since24h = new Date(nowMs - 86_400_000).toISOString()
  const wafBlocked24h = Number(db.selectFrom('waf_events').where('occurred_at', '>=', since24h).where('action', '=', 'blocked').count())
  const wafAnomalies24h = Number(db.selectFrom('waf_events').where('occurred_at', '>=', since24h).where('anomaly_score', '>=', WAF_ANOMALY_THRESHOLD).count())

  const feedAges = feeds.map((f) => {
    const updatedAt = utcIso(f.last_updated_at)
    const updatedMs = parseUtcMs(updatedAt)
    const ageHours = Number.isFinite(updatedMs)
      ? Math.max(0, Math.round((nowMs - updatedMs) / 3_600_000))
      : null
    return {
      id: Number(f.id),
      name: String(f.name),
      source: String(f.source),
      version: f.version ? String(f.version) : null,
      enabled: flag(f.enabled),
      lastUpdatedAt: updatedAt,
      ageHours,
    }
  })

  const incidents = buildCorrelatedIncidents().slice(0, 5)

  return {
    fleetScore,
    totalHosts: hosts.length,
    hostStates,
    openDetections: Number(db.selectFrom('detections').count()),
    heldQuarantine: heldQuarantineCount,
    criticalFindings: openCriticalFindings,
    kevExposures: kevExposureCount,
    totalExposures,
    wafBlocked24h,
    wafAnomalies24h,
    trend,
    feedAges,
    recentIncidents: incidents,
  }
}
