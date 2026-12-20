/**
 * Explainable per-host and fleet risk scoring (P10.06 & P10.12).
 *
 * Score starts at 100 and subtracts bounded penalties for concrete open issues:
 *   1. Open unsuppressed host findings: critical -20, high -10, medium -4, low -1 (cap -45)
 *   2. CVE exposures: KEV -25 each (cap -40); non-KEV critical -8, high -3 (cap -20)
 *   3. Recent file detections (7 days): critical -20, high -12, medium -5, low -2 (cap -35)
 *   4. Recent WAF anomalies (24 hours, score >= 5): -2 each (cap -15)
 *   5. Stale reporting (no report within `stale_host_minutes`): -15
 *
 * Every single deducted point traces to a specific database record and dashboard href so an
 * operator can open and resolve the exact cause.
 */
import { getSetting } from './settings'
import type { Severity } from './severity'

export interface RiskPenaltyItem {
  source: 'finding' | 'cve' | 'detection' | 'waf' | 'liveness'
  recordId: string
  severity: Severity
  label: string
  points: number
  href: string
}

export interface HostRiskScore {
  hostId: number
  score: number
  status: 'healthy' | 'attention' | 'critical' | 'stale' | 'revoked'
  stale: boolean
  staleMinutes: number | null
  formula: string
  penalties: RiskPenaltyItem[]
  counts: {
    findingsBySeverity: Record<Severity, number>
    kevExposures: number
    cveExposures: number
    recentDetections: number
    recentWafAnomalies: number
  }
}

export const RISK_FORMULA_DOC = '100 - min(45, findings) - min(40, KEV*25) - min(20, non-KEV CVEs) - min(35, 7d detections) - min(15, 24h WAF anomalies) - (stale ? 15 : 0)'

const FINDING_WEIGHT: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 4,
  high: 10,
  critical: 20,
}

const DETECTION_WEIGHT: Record<Severity, number> = {
  info: 0,
  low: 2,
  medium: 5,
  high: 12,
  critical: 20,
}

/** Whether a finding row's suppression is in force: set, and not past its expiry. */
export function isSuppressionActive(row: Record<string, unknown>, nowMs: number): boolean {
  if (!(row.suppressed === true || row.suppressed === 1))
    return false
  const expiresMs = parseUtcMs(row.suppression_expires_at ? String(row.suppression_expires_at) : null)
  return !(Number.isFinite(expiresMs) && expiresMs <= nowMs)
}

/**
 * Whether a finding row is open: its check still reports it and no suppression is in force. Every
 * count, score and list of open findings goes through this, so they agree.
 */
export function isFindingOpen(row: Record<string, unknown>, nowMs: number): boolean {
  return !row.resolved_at && !isSuppressionActive(row, nowMs)
}

/**
 * Parse a timestamp stored in SQLite or Postgres as UTC milliseconds.
 *
 * Stacks ORM and SQLite `CURRENT_TIMESTAMP` store UTC instants without a trailing `Z`
 * (e.g. `2026-12-06T14:14:36.957` or `2026-12-06 14:14:36`). JavaScript's `Date.parse` reads a
 * zone-less ISO string in the host's local timezone, which shifts stale-host detection by the
 * local UTC offset. Appending `Z` when no zone designator is present restores exact UTC parity.
 */
export function parseUtcMs(value: string | null | undefined): number {
  if (!value)
    return Number.NaN
  const trimmed = value.trim()
  if (!trimmed)
    return Number.NaN
  if (/(?:Z|[+-]\d{2}:?\d{2})$/i.test(trimmed))
    return Date.parse(trimmed)
  return Date.parse(`${trimmed.replace(' ', 'T')}Z`)
}

export function isHostStale(lastSeenAt: string | null | undefined, staleThresholdMinutes: number, nowMs = Date.now()): { stale: boolean, minutesAgo: number | null } {
  const seenMs = parseUtcMs(lastSeenAt)
  if (!Number.isFinite(seenMs))
    return { stale: true, minutesAgo: null }
  const minutesAgo = Math.max(0, Math.floor((nowMs - seenMs) / 60_000))
  return { stale: minutesAgo > staleThresholdMinutes, minutesAgo }
}

/** Pure risk-score computation over preloaded records for easy unit testing and batch fleet queries. */
export function computeHostRiskFromRecords(input: {
  host: { id: number, name: string, enrolmentState: string, lastSeenAt: string | null }
  findings: Array<Record<string, unknown>>
  exposures: Array<Record<string, unknown>>
  detections: Array<Record<string, unknown>>
  wafEvents: Array<Record<string, unknown>>
  staleThresholdMinutes?: number
  nowMs?: number
}): HostRiskScore {
  const nowMs = input.nowMs ?? Date.now()
  const staleThreshold = input.staleThresholdMinutes ?? getSetting('stale_host_minutes')
  const penalties: RiskPenaltyItem[] = []
  const findingsBySeverity: Record<Severity, number> = { info: 0, low: 0, medium: 0, high: 0, critical: 0 }

  // 1. Open unsuppressed host findings (cap 45)
  let findingPenalty = 0
  for (const f of input.findings) {
    if (!isFindingOpen(f, nowMs))
      continue
    const sev = String(f.severity ?? 'medium') as Severity
    if (sev in findingsBySeverity)
      findingsBySeverity[sev]++
    const weight = FINDING_WEIGHT[sev] ?? 0
    if (weight > 0 && findingPenalty < 45) {
      const applied = Math.min(weight, 45 - findingPenalty)
      findingPenalty += applied
      penalties.push({
        source: 'finding',
        recordId: String(f.id),
        severity: sev,
        label: `Host finding: ${String(f.title ?? f.check)}`,
        points: -applied,
        href: `/dashboard/hosts?host=${input.host.id}#finding-${String(f.id)}`,
      })
    }
  }

  // 2. CVE exposures: KEV (cap 40) + non-KEV critical/high (cap 20)
  let kevPenalty = 0
  let cvePenalty = 0
  let kevExposures = 0
  for (const c of input.exposures) {
    const isKev = c.kev === true || c.kev === 1
    const sev = String(c.severity ?? 'medium') as Severity
    if (isKev) {
      kevExposures++
      if (kevPenalty < 40) {
        const applied = Math.min(25, 40 - kevPenalty)
        kevPenalty += applied
        penalties.push({
          source: 'cve',
          recordId: String(c.id),
          severity: 'critical',
          label: `KEV ${String(c.cve_id)} on ${String(c.package)}@${String(c.installed_version)}`,
          points: -applied,
          href: `/dashboard/vulnerabilities?cve=${encodeURIComponent(String(c.cve_id))}`,
        })
      }
    }
    else {
      const weight = sev === 'critical' ? 8 : sev === 'high' ? 3 : 0
      if (weight > 0 && cvePenalty < 20) {
        const applied = Math.min(weight, 20 - cvePenalty)
        cvePenalty += applied
        penalties.push({
          source: 'cve',
          recordId: String(c.id),
          severity: sev,
          label: `${String(c.cve_id)} on ${String(c.package)}@${String(c.installed_version)}`,
          points: -applied,
          href: `/dashboard/vulnerabilities?cve=${encodeURIComponent(String(c.cve_id))}`,
        })
      }
    }
  }

  // 3. Recent file detections within 7 days (cap 35)
  const sevenDaysAgo = nowMs - DETECTION_WINDOW_MS
  let detectionPenalty = 0
  let recentDetections = 0
  for (const d of input.detections) {
    const ts = d.created_at ? parseUtcMs(String(d.created_at)) : nowMs
    if (Number.isFinite(ts) && ts < sevenDaysAgo)
      continue
    recentDetections++
    const sev = String(d.severity ?? 'high') as Severity
    const weight = DETECTION_WEIGHT[sev] ?? 0
    if (weight > 0 && detectionPenalty < 35) {
      const applied = Math.min(weight, 35 - detectionPenalty)
      detectionPenalty += applied
      penalties.push({
        source: 'detection',
        recordId: String(d.id),
        severity: sev,
        label: `Detection: ${String(d.signature)} (${String(d.path)})`,
        points: -applied,
        href: `/dashboard/detections?id=${String(d.id)}`,
      })
    }
  }

  // 4. Recent high-anomaly WAF events within 24 hours (cap 15)
  const oneDayAgo = nowMs - WAF_WINDOW_MS
  let wafPenalty = 0
  let recentWafAnomalies = 0
  for (const w of input.wafEvents) {
    const ts = w.occurred_at ? parseUtcMs(String(w.occurred_at)) : nowMs
    if (Number.isFinite(ts) && ts < oneDayAgo)
      continue
    const anomaly = Number(w.anomaly_score ?? 0)
    if (anomaly < WAF_ANOMALY_THRESHOLD)
      continue
    recentWafAnomalies++
    if (wafPenalty < 15) {
      const applied = Math.min(2, 15 - wafPenalty)
      wafPenalty += applied
      penalties.push({
        source: 'waf',
        recordId: String(w.id),
        severity: String(w.action) === 'blocked' ? 'medium' : 'high',
        label: `WAF rule ${String(w.rule_id ?? 'anomaly')} on ${String(w.site)} (score ${anomaly})`,
        points: -applied,
        href: `/dashboard/waf?site=${encodeURIComponent(String(w.site))}`,
      })
    }
  }

  // 5. Host liveness / staleness penalty
  const { stale, minutesAgo } = isHostStale(input.host.lastSeenAt, staleThreshold, nowMs)
  let stalePenalty = 0
  if (stale && input.host.enrolmentState === 'active') {
    stalePenalty = 15
    penalties.push({
      source: 'liveness',
      recordId: String(input.host.id),
      severity: 'high',
      label: minutesAgo === null
        ? 'Host has never reported a heartbeat'
        : `Host is stale (last seen ${minutesAgo} minutes ago, threshold ${staleThreshold} min)`,
      points: -stalePenalty,
      href: `/dashboard/hosts?host=${input.host.id}`,
    })
  }

  const totalPenalty = findingPenalty + kevPenalty + cvePenalty + detectionPenalty + wafPenalty + stalePenalty
  const score = Math.max(0, Math.min(100, 100 - totalPenalty))

  let status: HostRiskScore['status']
  if (input.host.enrolmentState === 'revoked')
    status = 'revoked'
  else if (stale)
    status = 'stale'
  else if (score < 50 || kevExposures > 0 || findingsBySeverity.critical > 0)
    status = 'critical'
  else if (score < 85 || recentDetections > 0)
    status = 'attention'
  else
    status = 'healthy'

  return {
    hostId: input.host.id,
    score,
    status,
    stale,
    staleMinutes: minutesAgo,
    formula: RISK_FORMULA_DOC,
    penalties,
    counts: {
      findingsBySeverity,
      kevExposures,
      cveExposures: input.exposures.length,
      recentDetections,
      recentWafAnomalies,
    },
  }
}

/** How far back a detection counts against a host's score. */
export const DETECTION_WINDOW_MS = 7 * 86_400_000
/** How far back a WAF anomaly counts against a host's score. */
export const WAF_WINDOW_MS = 86_400_000
/** The anomaly score from which a WAF event counts against a host's score. */
export const WAF_ANOMALY_THRESHOLD = 5

/**
 * The UTC calendar day an instant falls on, as `YYYY-MM-DD`. Every stored timestamp form starts
 * with its UTC day (ISO from ingest, the plain form SQLite's CURRENT_TIMESTAMP and the ORM write,
 * a Postgres timestamp), so `column >= utcDay(cutoff)` selects, by index and in both dialects,
 * every row at or after the cutoff and at most a day more. The exact cutoff is applied after.
 */
export function utcDay(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10)
}

export interface HostRiskRecords {
  findings: Array<Record<string, unknown>>
  exposures: Array<Record<string, unknown>>
  detections: Array<Record<string, unknown>>
  wafEvents: Array<Record<string, unknown>>
}

function emptyRecords(): HostRiskRecords {
  return { findings: [], exposures: [], detections: [], wafEvents: [] }
}

/**
 * What the score reads, per host, and nothing more: unresolved findings, CVE exposures, the
 * detections of the detection window and the WAF anomalies of the WAF window. Each table is read
 * once, so scoring the fleet costs one pass over these rows rather than one per host, and the
 * windows keep the old detections and WAF traffic, which are most of both tables, out of memory.
 *
 * A detection reaches its host through its scan; only the scans the recent detections name are
 * read.
 */
export function loadHostRiskRecords(nowMs: number, hostIds?: number[]): Map<number, HostRiskRecords> {
  const byHost = new Map<number, HostRiskRecords>()
  const recordsOf = (hostId: number): HostRiskRecords => {
    let records = byHost.get(hostId)
    if (!records) {
      records = emptyRecords()
      byHost.set(hostId, records)
    }
    return records
  }
  if (hostIds && hostIds.length === 0)
    return byHost
  let findingQuery = db.selectFrom('findings').selectAll().whereNull('resolved_at')
  if (hostIds)
    findingQuery = findingQuery.where('host_id', 'in', hostIds)
  for (const f of findingQuery.get() as Array<Record<string, unknown>>)
    recordsOf(Number(f.host_id)).findings.push(f)

  let exposureQuery = db.selectFrom('cve_exposures').selectAll()
  if (hostIds)
    exposureQuery = exposureQuery.where('host_id', 'in', hostIds)
  for (const e of exposureQuery.get() as Array<Record<string, unknown>>)
    recordsOf(Number(e.host_id)).exposures.push(e)

  let wafQuery = db.selectFrom('waf_events').selectAll()
    .where('occurred_at', '>=', utcDay(nowMs - WAF_WINDOW_MS))
    .where('anomaly_score', '>=', WAF_ANOMALY_THRESHOLD)
  if (hostIds)
    wafQuery = wafQuery.where('host_id', 'in', hostIds)
  for (const w of wafQuery.get() as Array<Record<string, unknown>>)
    recordsOf(Number(w.host_id)).wafEvents.push(w)

  const detections = db.selectFrom('detections').selectAll()
    .where('created_at', '>=', utcDay(nowMs - DETECTION_WINDOW_MS))
    .get() as Array<Record<string, unknown>>
  const scanHost = new Map<number, number>()
  const scanIds = [...new Set(detections.map(d => Number(d.scan_id)))]
  for (let i = 0; i < scanIds.length; i += 500) {
    const scans = db.selectFrom('scans').select(['id', 'host_id']).where('id', 'in', scanIds.slice(i, i + 500)).get() as Array<{ id: number, host_id: number }>
    for (const scan of scans)
      scanHost.set(Number(scan.id), Number(scan.host_id))
  }
  const wanted = hostIds ? new Set(hostIds) : null
  for (const d of detections) {
    const hostId = scanHost.get(Number(d.scan_id))
    if (hostId !== undefined && (!wanted || wanted.has(hostId)))
      recordsOf(hostId).detections.push(d)
  }

  return byHost
}

/** The records the score reads for one host, from what `loadHostRiskRecords` loaded. */
export function riskRecordsFor(loaded: Map<number, HostRiskRecords>, hostId: number): HostRiskRecords {
  return loaded.get(hostId) ?? emptyRecords()
}

/** Compute the explainable risk score for a single host from the database. */
export function computeHostRiskScore(hostId: number, nowMs = Date.now()): HostRiskScore | null {
  const host = db.selectFrom('hosts').selectAll().where('id', '=', hostId).first() as Record<string, unknown> | undefined
  if (!host)
    return null
  return computeHostRiskFromRecords({
    host: {
      id: Number(host.id),
      name: String(host.name),
      enrolmentState: String(host.enrolment_state ?? 'active'),
      lastSeenAt: host.last_seen_at ? String(host.last_seen_at) : null,
    },
    ...riskRecordsFor(loadHostRiskRecords(nowMs, [hostId]), hostId),
    nowMs,
  })
}
