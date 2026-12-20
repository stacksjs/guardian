/**
 * Detections across the fleet: filtered pages of them, one with its context, and CSV export.
 *
 * Part of the operator layer behind the dashboard pages and `/api/operator/*`: a page's server
 * script and its JSON endpoint call the same function, so both show the same thing. It only reads.
 */
import { HttpError } from '@stacksjs/error-handling'
import { raw } from '@stacksjs/query-builder'
import { hostLabels, hostName } from '../host-labels'
import { isFindingOpen, parseUtcMs, utcDay } from '../risk-score'
import { getSetting } from '../settings'
import type { Severity } from '../severity'
import { containsPattern } from '../sql-text'

export interface DetectionFilter {
  hostId?: number
  severity?: string
  signature?: string
  source?: string
  sha256?: string
  since?: string
  until?: string
  groupBy?: string
}

/** A detection as the dashboard, the API and the exports show it. */
export interface DetectionItem {
  id: number
  scanId: number
  hostId: number
  hostName: string
  platform: string
  path: string
  containerPath: string | null
  signature: string
  source: string
  severity: Severity
  sha256: string | null
  action: string
  quarantineId: number | null
  quarantineState: string | null
  createdAt: string
}

export interface DetectionGroup {
  signature: string
  source: string
  severity: Severity
  count: number
  hosts: string[]
  latestAt: string
}

/** How many detections one list response holds, by default and at most. */
export const DETECTION_PAGE = { default: 200, max: 1000 }
const DETECTION_SCAN_PAGE = 500

/**
 * Every detection the filter matches, newest first, one page at a time, enriched with its host
 * and quarantine state. Only a page is held at once, so the list, its grouping and the exports
 * cost memory by page, not by table.
 *
 * Severity, source, host, signature and hash narrow the query itself; a time bound is selected
 * from its UTC day and then applied exactly, as every stored timestamp form starts with its day.
 */
export function* walkDetections(filter: DetectionFilter = {}, options: { before?: number, pageSize?: number } = {}): Generator<DetectionItem[]> {
  const pageSize = options.pageSize ?? DETECTION_SCAN_PAGE
  const sinceMs = filter.since ? parseUtcMs(filter.since) : Number.NaN
  const untilMs = filter.until ? parseUtcMs(filter.until) : Number.NaN
  const hosts = hostLabels()

  let before = options.before && options.before > 0 ? options.before : Number.MAX_SAFE_INTEGER
  for (;;) {
    let query = db.selectFrom('detections').selectAll().where('id', '<', before)
    if (filter.severity)
      query = query.where('severity', '=', filter.severity)
    if (filter.source)
      query = query.where('source', '=', filter.source)
    if (filter.hostId)
      query = query.whereRaw(raw`scan_id IN (SELECT id FROM scans WHERE host_id = ${Math.trunc(Number(filter.hostId))})`)
    if (filter.signature)
      query = query.whereRaw(raw`lower(signature) LIKE ${containsPattern(filter.signature)} ESCAPE '\\'`)
    if (filter.sha256)
      query = query.whereRaw(raw`lower(sha256) LIKE ${containsPattern(filter.sha256)} ESCAPE '\\'`)
    if (Number.isFinite(sinceMs))
      query = query.where('created_at', '>=', utcDay(sinceMs))
    if (Number.isFinite(untilMs))
      query = query.where('created_at', '<', utcDay(untilMs + 86_400_000))
    const rows = query.orderBy('id', 'desc').limit(pageSize).get() as Array<Record<string, unknown>>
    if (rows.length === 0)
      return
    before = Number(rows[rows.length - 1]!.id)

    const scanHost = new Map<number, number>()
    const scanIds = [...new Set(rows.map(d => Number(d.scan_id)))]
    for (const scan of db.selectFrom('scans').select(['id', 'host_id']).where('id', 'in', scanIds).get() as Array<{ id: number, host_id: number }>)
      scanHost.set(Number(scan.id), Number(scan.host_id))
    const quarantine = new Map<number, Record<string, unknown>>()
    for (const q of db.selectFrom('quarantine_items').selectAll().where('detection_id', 'in', rows.map(d => Number(d.id))).get() as Array<Record<string, unknown>>)
      quarantine.set(Number(q.detection_id), q)

    const page: DetectionItem[] = []
    for (const d of rows) {
      const createdMs = parseUtcMs(d.created_at ? String(d.created_at) : null)
      if (Number.isFinite(sinceMs) && !(createdMs >= sinceMs))
        continue
      if (Number.isFinite(untilMs) && !(createdMs <= untilMs))
        continue
      const hostId = scanHost.get(Number(d.scan_id)) ?? 0
      const q = quarantine.get(Number(d.id))
      page.push({
        id: Number(d.id),
        scanId: Number(d.scan_id),
        hostId,
        hostName: hostName(hosts, hostId),
        platform: hosts.get(hostId)?.platform ?? 'linux',
        path: String(d.path),
        containerPath: d.container_path ? String(d.container_path) : null,
        signature: String(d.signature),
        source: String(d.source ?? 'clamav'),
        severity: String(d.severity ?? 'high') as Severity,
        sha256: d.sha256 ? String(d.sha256) : null,
        action: String(d.action ?? 'reported'),
        quarantineId: q ? Number(q.id) : null,
        quarantineState: q ? String(q.state) : null,
        createdAt: String(d.created_at ?? ''),
      })
    }
    yield page
    if (rows.length < pageSize)
      return
  }
}

/**
 * The newest detections the filter matches, at most `limit` of them, older than `before` when it
 * is given; `nextBefore` continues the list, and is null at its end. Grouped by signature, the
 * groups cover every match, not only this page.
 */
export function listDetections(filter: DetectionFilter = {}, page: { limit?: number, before?: number } = {}): {
  items: DetectionItem[]
  grouped: DetectionGroup[] | null
  nextBefore: number | null
} {
  const limit = Math.min(Math.max(Math.trunc(page.limit ?? DETECTION_PAGE.default) || DETECTION_PAGE.default, 1), DETECTION_PAGE.max)
  const items: DetectionItem[] = []
  let more = false
  for (const batch of walkDetections(filter, { before: page.before })) {
    for (const item of batch) {
      if (items.length === limit) {
        more = true
        break
      }
      items.push(item)
    }
    if (more)
      break
  }
  const nextBefore = more ? items[items.length - 1]!.id : null

  if (filter.groupBy !== 'signature')
    return { items, grouped: null, nextBefore }

  // Newest first, so each group's first detection sets its source, severity and latest time.
  const groups = new Map<string, { signature: string, source: string, severity: Severity, count: number, hosts: Set<string>, latestAt: string }>()
  for (const batch of walkDetections(filter)) {
    for (const item of batch) {
      const group = groups.get(item.signature)
      if (group) {
        group.count++
        group.hosts.add(item.hostName)
      }
      else {
        groups.set(item.signature, { signature: item.signature, source: item.source, severity: item.severity, count: 1, hosts: new Set([item.hostName]), latestAt: item.createdAt })
      }
    }
  }
  const grouped = [...groups.values()].map(g => ({ ...g, hosts: [...g.hosts] })).sort((a, b) => b.count - a.count)
  return { items, grouped, nextBefore }
}

/** Detection detail including scan, host, quarantine record, and related WAF/host events (P10.07). */
export function getDetectionDetail(detectionId: number) {
  const det = db.selectFrom('detections').selectAll().where('id', '=', detectionId).first() as Record<string, unknown> | undefined
  if (!det)
    throw new HttpError(404, 'Detection not found')
  const scan = db.selectFrom('scans').selectAll().where('id', '=', Number(det.scan_id)).first() as Record<string, unknown> | undefined
  const hostId = scan ? Number(scan.host_id) : 0
  const host = hostId ? db.selectFrom('hosts').selectAll().where('id', '=', hostId).first() as Record<string, unknown> | undefined : undefined
  const quarantine = db.selectFrom('quarantine_items').selectAll().where('detection_id', '=', detectionId).first() as Record<string, unknown> | undefined

  const detTs = parseUtcMs(String(det.created_at ?? ''))
  const windowMs = getSetting('correlation_window_minutes') * 60_000
  const relatedWaf = hostId
    ? (db.selectFrom('waf_events').selectAll().where('host_id', '=', hostId).orderBy('id', 'desc').limit(100).get() as Array<Record<string, unknown>>)
        .filter(w => !Number.isFinite(detTs) || Math.abs(parseUtcMs(String(w.occurred_at ?? '')) - detTs) <= windowMs)
        .slice(0, 10)
    : []
  const relatedFindings = hostId
    ? (db.selectFrom('findings').selectAll().where('host_id', '=', hostId).orderBy('id', 'desc').limit(50).get() as Array<Record<string, unknown>>)
        .filter(f => isFindingOpen(f, Date.now()))
        .slice(0, 10)
    : []

  return {
    detection: {
      id: Number(det.id),
      path: String(det.path),
      containerPath: det.container_path ? String(det.container_path) : null,
      signature: String(det.signature),
      source: String(det.source),
      severity: String(det.severity),
      sha256: det.sha256 ? String(det.sha256) : null,
      action: String(det.action),
      createdAt: String(det.created_at ?? ''),
    },
    scan: scan
      ? {
          id: Number(scan.id),
          target: String(scan.target),
          trigger: String(scan.trigger),
          startedAt: String(scan.started_at),
          finishedAt: scan.finished_at ? String(scan.finished_at) : null,
          files: Number(scan.files ?? 0),
          bytes: Number(scan.bytes ?? 0),
          engineVersion: scan.engine_version ? String(scan.engine_version) : null,
          databaseVersion: scan.database_version ? String(scan.database_version) : null,
        }
      : null,
    host: host ? { id: Number(host.id), name: String(host.name), platform: String(host.platform), role: String(host.role) } : null,
    quarantine: quarantine
      ? {
          id: Number(quarantine.id),
          storedAt: String(quarantine.stored_at),
          originalPath: String(quarantine.original_path),
          size: Number(quarantine.size ?? 0),
          state: String(quarantine.state),
        }
      : null,
    relatedWaf,
    relatedFindings,
  }
}

/**
 * Detections as RFC 4180 CSV rows, after a header line unless `header` is false (for a later page).
 * A cell that starts like a formula is prefixed with `'`, so a spreadsheet shows it rather than runs it.
 */
export function detectionsToCsv(items: DetectionItem[], options: { header?: boolean } = {}): string {
  const cell = (v: unknown): string => {
    let s = String(v ?? '')
    if (/^[=+\-@\t\r]/.test(s))
      s = `'${s}`
    return `"${s.replaceAll('"', '""')}"`
  }
  const header = ['id', 'host', 'severity', 'signature', 'source', 'path', 'sha256', 'action', 'createdAt']
  const lines = options.header === false ? [] : [header.join(',')]
  for (const item of items) {
    lines.push([
      item.id,
      item.hostName,
      item.severity,
      item.signature,
      item.source,
      item.path,
      item.sha256 ?? '',
      item.action,
      item.createdAt,
    ].map(cell).join(','))
  }
  return lines.length === 0 ? '' : `${lines.join('\n')}\n`
}
