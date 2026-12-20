/**
 * Operator query and command layer powering Guardian's web dashboard and `/api/operator/*` routes.
 *
 * Every mutation records an immutable entry in `audit_logs` (app/Guardian/audit.ts). Queries are
 * shared directly between SSR STX pages (`<script server>`) and JSON API endpoints so both stay
 * consistent.
 */
import { HttpError } from '@stacksjs/error-handling'
import { raw } from '@stacksjs/query-builder'
import { diffPolicies, type GuardianPolicy, normalizePolicy, parsePolicy, POLICY_LIMITS } from '../../packages/core/src/policy'
import { FINDING_CATEGORIES, HOST_PLATFORMS, HOST_ROLES } from '../../packages/core/src/report'
import { parseTimestampInput } from '../../packages/core/src/time'
import { listAuditLogs, recordAudit } from './audit'
import { buildCorrelatedIncidents } from './correlation'
import { POLICY_TARGET_TYPES, type PolicyTargetType, governingAssignment } from './ingest'
import { computeHostRiskFromRecords, computeHostRiskScore, isFindingOpen, isHostStale, isSuppressionActive, loadHostRiskRecords, parseUtcMs, riskRecordsFor, utcDay, WAF_ANOMALY_THRESHOLD } from './risk-score'
import { getSecretSetting, getSetting, getSettingsSnapshot, setSecretSetting, setSetting } from './settings'
import { containsPattern } from './sql-text'
import { type Severity, severityRank } from './severity'
import { approveVirtualPatch, listVirtualPatches, proposeVirtualPatchesForHost, rollbackVirtualPatch } from './virtual-patch'
import {
  type ParanoiaLevel,
  addSiteExclusion,
  evaluateGraduationChecklist,
  exactPathPattern,
  graduateSiteToBlocking,
  renderExclusionConfigPatch,
  rollbackSiteToDetection,
  siteGraduation,
  updateSiteGraduationChecks,
} from './waf-enforcement'
import { listFederatedNodes } from './waf-federation'
import type { WafExclusionSample } from '../../resources/functions/waf-exclusion'

function parseJsonSafe<T>(raw: unknown, fallback: T): T {
  if (raw === null || raw === undefined || raw === '')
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
        lastSeenAt: h.last_seen_at ? String(h.last_seen_at) : null,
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
    kevExposureCount += records.exposures.filter(e => e.kev === true || e.kev === 1).length
    totalExposures += records.exposures.length
  }
  const heldQuarantineCount = Number(db.selectFrom('quarantine_items').where('state', '=', 'held').count())
  // Ingest writes every occurred_at as a full ISO instant, so an ISO bound is exact here.
  const since24h = new Date(nowMs - 86_400_000).toISOString()
  const wafBlocked24h = Number(db.selectFrom('waf_events').where('occurred_at', '>=', since24h).where('action', '=', 'blocked').count())
  const wafAnomalies24h = Number(db.selectFrom('waf_events').where('occurred_at', '>=', since24h).where('anomaly_score', '>=', WAF_ANOMALY_THRESHOLD).count())

  const feedAges = feeds.map((f) => {
    const updatedAt = f.last_updated_at ? String(f.last_updated_at) : null
    const updatedMs = parseUtcMs(updatedAt)
    const ageHours = Number.isFinite(updatedMs)
      ? Math.max(0, Math.round((nowMs - updatedMs) / 3_600_000))
      : null
    return {
      id: Number(f.id),
      name: String(f.name),
      source: String(f.source),
      version: f.version ? String(f.version) : null,
      enabled: f.enabled === true || f.enabled === 1,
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
  const hosts = new Map<number, { name: string, platform: string }>()
  for (const h of db.selectFrom('hosts').select(['id', 'name', 'platform']).get() as Array<{ id: number, name: string, platform: string }>)
    hosts.set(Number(h.id), { name: String(h.name), platform: String(h.platform) })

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
      const host = hosts.get(hostId)
      const q = quarantine.get(Number(d.id))
      page.push({
        id: Number(d.id),
        scanId: Number(d.scan_id),
        hostId,
        hostName: host?.name ?? `host-${hostId}`,
        platform: host?.platform ?? 'linux',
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

/** List quarantine items across the fleet (P10.07). */
/** The rows of `table` whose `column` is one of `values`, read in bounded `IN` lists. */
function rowsWhereIn(table: 'detections' | 'scans' | 'quarantine_items', column: string, values: number[]): Array<Record<string, unknown>> {
  const unique = [...new Set(values)]
  const rows: Array<Record<string, unknown>> = []
  for (let i = 0; i < unique.length; i += 500)
    rows.push(...db.selectFrom(table).selectAll().where(column, 'in', unique.slice(i, i + 500)).get() as Array<Record<string, unknown>>)
  return rows
}

/**
 * Quarantine items, newest first, with the host and the detection each came from. Only the
 * detections and scans the items name are read, not the tables; `ids` reads only those items.
 */
export function listQuarantineItems(filter: { state?: string, hostId?: number, ids?: number[] } = {}) {
  const hosts = db.selectFrom('hosts').select(['id', 'name']).get() as Array<{ id: number, name: string }>
  const hostMap = new Map<number, string>()
  for (const h of hosts)
    hostMap.set(Number(h.id), String(h.name))

  let rows: Array<Record<string, unknown>>
  if (filter.ids) {
    rows = rowsWhereIn('quarantine_items', 'id', filter.ids).sort((a, b) => Number(b.id) - Number(a.id))
    if (filter.state)
      rows = rows.filter(q => String(q.state ?? 'held') === filter.state)
  }
  else {
    let query = db.selectFrom('quarantine_items').selectAll()
    if (filter.state)
      query = query.where('state', '=', filter.state)
    rows = query.orderBy('id', 'desc').get() as Array<Record<string, unknown>>
  }

  const detMap = new Map<number, Record<string, unknown>>()
  for (const d of rowsWhereIn('detections', 'id', rows.filter(q => q.detection_id).map(q => Number(q.detection_id))))
    detMap.set(Number(d.id), d)
  const scanHost = new Map<number, number>()
  const unhosted = rows.filter(q => !q.host_id && q.detection_id && detMap.has(Number(q.detection_id)))
  for (const scan of rowsWhereIn('scans', 'id', unhosted.map(q => Number(detMap.get(Number(q.detection_id))!.scan_id))))
    scanHost.set(Number(scan.id), Number(scan.host_id))

  return rows.map((q) => {
    const det = q.detection_id ? detMap.get(Number(q.detection_id)) : undefined
    const hostId = q.host_id
      ? Number(q.host_id)
      : det ? (scanHost.get(Number(det.scan_id)) ?? 0) : 0
    return {
      id: Number(q.id),
      detectionId: q.detection_id ? Number(q.detection_id) : null,
      hostId,
      hostName: hostMap.get(hostId) ?? (hostId ? `host-${hostId}` : 'local'),
      storedAt: String(q.stored_at),
      originalPath: String(q.original_path),
      size: Number(q.size ?? 0),
      sha256: q.sha256 ? String(q.sha256) : (det?.sha256 ? String(det.sha256) : null),
      signature: q.signature ? String(q.signature) : (det?.signature ? String(det.signature) : null),
      severity: det?.severity ? String(det.severity) : 'high',
      state: String(q.state ?? 'held'),
      restoredAt: q.restored_at ? String(q.restored_at) : null,
      restoredBy: q.restored_by ? String(q.restored_by) : null,
      restoreOverride: q.restore_override === true || q.restore_override === 1,
      restoreReason: q.restore_reason ? String(q.restore_reason) : null,
      deletedAt: q.deleted_at ? String(q.deleted_at) : null,
      deletedBy: q.deleted_by ? String(q.deleted_by) : null,
      deleteReason: q.delete_reason ? String(q.delete_reason) : null,
      createdAt: String(q.created_at ?? ''),
    }
  }).filter((item) => {
    if (filter.state && item.state !== filter.state)
      return false
    if (filter.hostId && item.hostId !== filter.hostId)
      return false
    return true
  })
}

/** Quarantine item id to the kind of its restore or delete command still waiting for the host. */
function openQuarantineCommands(): Map<number, string> {
  const rows = db.selectFrom('host_commands')
    .select(['kind', 'payload'])
    .where('kind', 'in', ['quarantine_restore', 'quarantine_delete'])
    .where('status', 'in', ['pending', 'delivered'])
    .get() as Array<{ kind: string, payload: unknown }>
  const open = new Map<number, string>()
  for (const row of rows) {
    let payload: { quarantineItemId?: unknown } | null = null
    try {
      payload = typeof row.payload === 'string' ? JSON.parse(row.payload) : row.payload as typeof payload
    }
    catch {
      continue
    }
    const itemId = Number(payload?.quarantineItemId)
    if (Number.isInteger(itemId) && itemId > 0)
      open.set(itemId, String(row.kind))
  }
  return open
}

export interface QuarantineCommandInput {
  action: 'restore' | 'delete'
  ids: number[]
  confirmed: boolean
  expectedCount: number
  overrideSignature?: boolean
  reason?: string
  actor: string
}

/**
 * Queue restore or permanent-delete commands for one or more quarantine items (P10.07).
 *
 * Refuses to act without explicit confirmation matching the exact file count, and refuses to
 * restore a file whose signature still matches without `overrideSignature: true` and a reason.
 */
export function queueQuarantineAction(input: QuarantineCommandInput): {
  queuedCommands: number
  affectedFiles: number
  affectedHosts: number
  commandIds: number[]
} {
  if (!Array.isArray(input.ids) || input.ids.length === 0)
    throw new HttpError(422, 'Select at least one quarantine item.')
  if (!input.ids.every(id => Number.isSafeInteger(id) && id > 0))
    throw new HttpError(422, 'Quarantine items are named by their whole-number ids.')
  if (new Set(input.ids).size !== input.ids.length)
    throw new HttpError(422, 'Each quarantine item can be selected only once.')
  if (!input.confirmed || input.expectedCount !== input.ids.length)
    throw new HttpError(422, `Confirmation required: expectedCount must equal ${input.ids.length} and confirmed must be true.`)

  const byId = new Map(listQuarantineItems({ ids: input.ids }).map(item => [item.id, item]))
  const selected = input.ids.map((id) => {
    const item = byId.get(id)
    if (!item)
      throw new HttpError(404, `Quarantine item ${id} not found.`)
    if (item.state !== 'held')
      throw new HttpError(409, `Quarantine item ${id} is already ${item.state}.`)
    // Only an enrolled host's agent can restore or delete the file; nothing would carry the
    // command out, and the item would wait for it forever.
    if (item.hostId <= 0)
      throw new HttpError(409, `Quarantine item ${id} is not held by an enrolled host, so no agent can ${input.action} it.`)
    return item
  })

  if (input.action === 'restore') {
    const hasActiveSignature = selected.some(item => Boolean(item.signature))
    if (hasActiveSignature && !input.overrideSignature)
      throw new HttpError(422, 'Restoring a file whose signature still matches requires an explicit overrideSignature confirmation.')
    if (hasActiveSignature && (!input.reason || input.reason.trim().length < 4))
      throw new HttpError(422, 'A reason is required when overriding a matching signature on restore.')
  }

  const now = new Date().toISOString()
  const commandIds: number[] = []
  const affectedHosts = new Set<number>()

  db.transaction(() => {
    // An item already waiting for a restore or delete gets no second command: the two could
    // otherwise both be queued, and the host would carry out whichever it reached first.
    const waiting = openQuarantineCommands()
    for (const item of selected) {
      const open = waiting.get(item.id)
      if (open)
        throw new HttpError(409, `Quarantine item ${item.id} already has a ${open === 'quarantine_restore' ? 'restore' : 'delete'} waiting for its host.`)
    }
    for (const item of selected) {
      affectedHosts.add(item.hostId)
      const cmd = HostCommand.create({
        hostId: item.hostId,
        kind: input.action === 'restore' ? 'quarantine_restore' : 'quarantine_delete',
        payload: JSON.stringify({
          quarantineItemId: item.id,
          storedAt: item.storedAt,
          originalPath: item.originalPath,
          sha256: item.sha256,
        }),
        status: 'pending',
        issuedBy: input.actor,
        reason: input.reason?.trim() || null,
        overrideSignature: Boolean(input.overrideSignature),
      })
      commandIds.push(Number(cmd.id))

      if (input.action === 'restore') {
        db.updateTable('quarantine_items')
          .set({
            restored_by: input.actor,
            restore_override: Boolean(input.overrideSignature),
            restore_reason: input.reason?.trim() || null,
            updated_at: now,
          })
          .where('id', '=', item.id)
          .execute()
      }
      else {
        db.updateTable('quarantine_items')
          .set({
            deleted_by: input.actor,
            delete_reason: input.reason?.trim() || null,
            updated_at: now,
          })
          .where('id', '=', item.id)
          .execute()
      }

      recordAudit({
        actor: input.actor,
        action: input.action === 'restore' ? 'quarantine.restore_requested' : 'quarantine.delete_requested',
        targetType: 'quarantine_item',
        targetId: item.id,
        reason: input.reason?.trim() || null,
        metadata: {
          hostId: item.hostId,
          originalPath: item.originalPath,
          signature: item.signature,
          overrideSignature: Boolean(input.overrideSignature),
          permanent: input.action === 'delete',
        },
      })
    }
  })

  return {
    queuedCommands: commandIds.length,
    affectedFiles: selected.length,
    affectedHosts: affectedHosts.size,
    commandIds,
  }
}

/** List all enrolled hosts with stale status, protection summary, finding counts, and risk score (P10.08). */
export function listHosts(nowMs = Date.now()) {
  const hosts = db.selectFrom('hosts').selectAll().orderBy('id', 'asc').get() as Array<Record<string, unknown>>
  const staleThreshold = getSetting('stale_host_minutes')
  const loaded = loadHostRiskRecords(nowMs)

  return hosts.map((h) => {
    const id = Number(h.id)
    const risk = computeHostRiskFromRecords({
      host: {
        id,
        name: String(h.name),
        enrolmentState: String(h.enrolment_state ?? 'active'),
        lastSeenAt: h.last_seen_at ? String(h.last_seen_at) : null,
      },
      ...riskRecordsFor(loaded, id),
      staleThresholdMinutes: staleThreshold,
      nowMs,
    })

    const protection = parseJsonSafe<Record<string, unknown>>(h.protection, {})
    return {
      id,
      name: String(h.name),
      nodeId: String(h.node_id),
      platform: String(h.platform),
      role: String(h.role),
      enrolmentState: String(h.enrolment_state),
      agentVersion: h.agent_version ? String(h.agent_version) : null,
      databaseVersion: h.database_version ? String(h.database_version) : null,
      lastSeenAt: h.last_seen_at ? String(h.last_seen_at) : null,
      stale: risk.stale,
      staleMinutes: risk.staleMinutes,
      status: risk.status,
      score: risk.score,
      protection: {
        realtime: Boolean(protection.realtime),
        daemonHealthy: protection.daemonHealthy !== false && !risk.stale,
      },
      findingsBySeverity: risk.counts.findingsBySeverity,
      kevExposures: risk.counts.kevExposures,
      recentDetections: risk.counts.recentDetections,
    }
  })
}

/** Full detail for a single host: categorized findings, scans, CVE summary, WAF summary, and risk breakdown (P10.08). */
export function getHostDetail(hostId: number, nowMs = Date.now()) {
  const host = db.selectFrom('hosts').selectAll().where('id', '=', hostId).first() as Record<string, unknown> | undefined
  if (!host)
    throw new HttpError(404, 'Host not found')

  const risk = computeHostRiskScore(hostId, nowMs)!
  const rawFindings = db.selectFrom('findings').selectAll().where('host_id', '=', hostId).orderBy('id', 'desc').get() as Array<Record<string, unknown>>
  const findingsByCategory: Record<string, Array<Record<string, unknown>>> = {}
  for (const cat of FINDING_CATEGORIES)
    findingsByCategory[cat] = []

  for (const f of rawFindings) {
    const cat = String(f.category ?? 'hardening')
    if (!findingsByCategory[cat])
      findingsByCategory[cat] = []
    findingsByCategory[cat]!.push({
      id: Number(f.id),
      findingKey: String(f.finding_key),
      check: String(f.check),
      category: cat,
      severity: String(f.severity),
      title: String(f.title),
      remediation: f.remediation ? String(f.remediation) : null,
      details: parseJsonSafe(f.details, null),
      firstSeenAt: String(f.first_seen_at ?? ''),
      lastSeenAt: String(f.last_seen_at ?? ''),
      // Suppressed means in force now; an expired suppression leaves the finding open again.
      suppressed: isSuppressionActive(f, nowMs),
      suppressionReason: f.suppression_reason ? String(f.suppression_reason) : null,
      suppressionExpiresAt: f.suppression_expires_at ? String(f.suppression_expires_at) : null,
      suppressedBy: f.suppressed_by ? String(f.suppressed_by) : null,
      resolvedAt: f.resolved_at ? String(f.resolved_at) : null,
    })
  }
  // Only the categories this host has findings in, in zav's order.
  for (const cat of FINDING_CATEGORIES) {
    if (findingsByCategory[cat]!.length === 0)
      delete findingsByCategory[cat]
  }

  const scans = (db.selectFrom('scans').selectAll().where('host_id', '=', hostId).orderBy('id', 'desc').limit(20).get() as Array<Record<string, unknown>>).map(s => ({
    id: Number(s.id),
    target: String(s.target),
    trigger: String(s.trigger),
    startedAt: String(s.started_at),
    finishedAt: s.finished_at ? String(s.finished_at) : null,
    files: Number(s.files ?? 0),
    bytes: Number(s.bytes ?? 0),
    infected: Number(s.infected ?? 0),
    errors: Number(s.errors ?? 0),
  }))

  const exposures = (db.selectFrom('cve_exposures').selectAll().where('host_id', '=', hostId).get() as Array<Record<string, unknown>>)
    .sort((a, b) => Number(b.kev === true || b.kev === 1) - Number(a.kev === true || a.kev === 1) || Number(b.cvss ?? 0) - Number(a.cvss ?? 0))

  const wafEvents = db.selectFrom('waf_events').selectAll().where('host_id', '=', hostId).orderBy('id', 'desc').limit(100).get() as Array<Record<string, unknown>>
  const sites = [...new Set(wafEvents.map(w => String(w.site)))]
  const commands = db.selectFrom('host_commands').selectAll().where('host_id', '=', hostId).orderBy('id', 'desc').limit(20).get() as Array<Record<string, unknown>>

  const { stale, minutesAgo } = isHostStale(host.last_seen_at ? String(host.last_seen_at) : null, getSetting('stale_host_minutes'), nowMs)
  return {
    host: {
      id: Number(host.id),
      name: String(host.name),
      nodeId: String(host.node_id),
      platform: String(host.platform),
      role: String(host.role),
      enrolmentState: String(host.enrolment_state),
      agentVersion: host.agent_version ? String(host.agent_version) : null,
      databaseVersion: host.database_version ? String(host.database_version) : null,
      lastSeenAt: host.last_seen_at ? String(host.last_seen_at) : null,
      stale,
      staleMinutes: minutesAgo,
      protection: parseJsonSafe<Record<string, unknown>>(host.protection, {}),
    },
    risk,
    findingsByCategory,
    scans,
    cveSummary: {
      total: exposures.length,
      kev: exposures.filter(e => e.kev === true || e.kev === 1).length,
      critical: exposures.filter(e => String(e.severity) === 'critical').length,
      topExposures: exposures.slice(0, 10),
    },
    wafSummary: {
      sites,
      totalEvents: wafEvents.length,
      blocked: wafEvents.filter(w => w.action === 'blocked').length,
      logged: wafEvents.filter(w => w.action === 'logged').length,
    },
    recentCommands: commands.map(c => ({
      id: Number(c.id),
      kind: String(c.kind),
      status: String(c.status),
      issuedBy: c.issued_by ? String(c.issued_by) : null,
      completedAt: c.completed_at ? String(c.completed_at) : null,
      createdAt: c.created_at ? String(c.created_at) : null,
    })),
  }
}

/** Suppress a host finding with a required reason and optional expiry, syncing to the host policy (P10.08). */
export function suppressFinding(
  findingId: number,
  input: { reason: string, expiresAt?: string | null },
  actor: string,
) {
  const reason = (input.reason ?? '').trim()
  // Hosts receive the reason in their policy, which holds reasons of at most this length.
  if (reason.length < 4 || reason.length > POLICY_LIMITS.reasonLength)
    throw new HttpError(422, `Suppression reason must be 4 to ${POLICY_LIMITS.reasonLength} characters.`)
  const expiresMs = input.expiresAt ? parseTimestampInput(input.expiresAt) : null
  if (expiresMs !== null && !Number.isFinite(expiresMs))
    throw new HttpError(422, 'expiresAt must be an ISO 8601 date or date and time; one with no zone is UTC.')
  const expiresAt = expiresMs === null ? null : new Date(expiresMs).toISOString()

  const row = db.selectFrom('findings').selectAll().where('id', '=', findingId).first() as Record<string, unknown> | undefined
  if (!row)
    throw new HttpError(404, 'Finding not found')

  const hostId = Number(row.host_id)
  const now = new Date().toISOString()
  db.transaction(() => {
    db.updateTable('findings')
      .set({
        suppressed: true,
        suppression_reason: reason,
        suppression_expires_at: expiresAt,
        suppressed_by: actor,
        updated_at: now,
      })
      .where('id', '=', findingId)
      .execute()

    HostCommand.create({
      hostId,
      kind: 'policy_sync',
      payload: JSON.stringify({ findingKey: row.finding_key, action: 'suppress', reason, expiresAt }),
      status: 'pending',
      issuedBy: actor,
      reason,
      overrideSignature: false,
    })

    recordAudit({
      actor,
      action: 'finding.suppressed',
      targetType: 'finding',
      targetId: findingId,
      reason,
      metadata: { hostId, findingKey: row.finding_key, expiresAt },
    })
  })

  return { suppressed: true, findingId, hostId, syncedToHost: true }
}

/** Remove suppression on a finding and queue a policy sync to the host. */
export function unsuppressFinding(findingId: number, actor: string) {
  const row = db.selectFrom('findings').selectAll().where('id', '=', findingId).first() as Record<string, unknown> | undefined
  if (!row)
    throw new HttpError(404, 'Finding not found')
  const hostId = Number(row.host_id)
  const now = new Date().toISOString()
  db.transaction(() => {
    db.updateTable('findings')
      .set({
        suppressed: false,
        suppression_reason: null,
        suppression_expires_at: null,
        suppressed_by: null,
        updated_at: now,
      })
      .where('id', '=', findingId)
      .execute()

    HostCommand.create({
      hostId,
      kind: 'policy_sync',
      payload: JSON.stringify({ findingKey: row.finding_key, action: 'unsuppress' }),
      status: 'pending',
      issuedBy: actor,
      overrideSignature: false,
    })

    recordAudit({
      actor,
      action: 'finding.unsuppressed',
      targetType: 'finding',
      targetId: findingId,
      metadata: { hostId, findingKey: row.finding_key },
    })
  })
  return { suppressed: false, findingId }
}

/** Permanently remove a host and its child telemetry records after revocation (P10.08). */
export function removeHost(hostId: number, actor: string, reason?: string) {
  const host = db.selectFrom('hosts').selectAll().where('id', '=', hostId).first() as Record<string, unknown> | undefined
  if (!host)
    throw new HttpError(404, 'Host not found')
  // Removal is for a host already cut off: an enrolled one is still sending telemetry and holds
  // files in quarantine its agent can still restore.
  if (String(host.enrolment_state) !== 'revoked')
    throw new HttpError(409, `Revoke host ${String(host.name)} before removing it.`)

  db.transaction(() => {
    const heldQuarantine = Number(db.selectFrom('quarantine_items')
      .where('state', '=', 'held')
      .where(db.raw('(host_id = ? OR detection_id IN (SELECT detections.id FROM detections INNER JOIN scans ON scans.id = detections.scan_id WHERE scans.host_id = ?))', [hostId, hostId]))
      .count())
    // Subqueries rather than lists of ids: a busy host's scans and detections would pass the
    // database's limit on bound variables.
    db.deleteFrom('quarantine_items')
      .where(db.raw('detection_id IN (SELECT detections.id FROM detections INNER JOIN scans ON scans.id = detections.scan_id WHERE scans.host_id = ?)', [hostId]))
      .execute()
    db.deleteFrom('detections').where(db.raw('scan_id IN (SELECT id FROM scans WHERE host_id = ?)', [hostId])).execute()
    db.deleteFrom('quarantine_items').where('host_id', '=', hostId).execute()
    db.deleteFrom('scans').where('host_id', '=', hostId).execute()
    db.deleteFrom('findings').where('host_id', '=', hostId).execute()
    db.deleteFrom('cve_exposures').where('host_id', '=', hostId).execute()
    db.deleteFrom('waf_events').where('host_id', '=', hostId).execute()
    db.deleteFrom('host_commands').where('host_id', '=', hostId).execute()
    db.deleteFrom('virtual_patches').where('host_id', '=', hostId).execute()
    db.deleteFrom('enrolment_tokens').where('host_id', '=', hostId).execute()
    // An assignment to this host would otherwise outlive it, and govern a later host given its id.
    const assignments = db.deleteFrom('policy_assignments').where('target_type', '=', 'host').where('target_value', '=', String(hostId)).execute()
    db.deleteFrom('hosts').where('id', '=', hostId).execute()

    recordAudit({
      actor,
      action: 'host.removed',
      targetType: 'host',
      targetId: hostId,
      reason: reason ?? null,
      metadata: { name: host.name, nodeId: host.node_id, heldQuarantine, policyAssignments: Number(assignments) },
    })
  })
  return { removed: true, hostId }
}

const REMOTE_COMMAND_KINDS = ['scan_now', 'feed_update', 'policy_sync'] as const
export type RemoteCommandKind = typeof REMOTE_COMMAND_KINDS[number]

/** Queue an on-demand remote command (`scan_now`, `feed_update`, or `policy_sync`) for an enrolled host (#60). */
export function queueRemoteHostCommand(
  hostId: number,
  input: { kind: RemoteCommandKind, payload?: Record<string, unknown>, reason?: string },
  actor: string,
) {
  const host = db.selectFrom('hosts').selectAll().where('id', '=', hostId).first() as Record<string, unknown> | undefined
  if (!host)
    throw new HttpError(404, 'Host not found')
  if (String(host.enrolment_state ?? 'active') === 'revoked')
    throw new HttpError(409, 'Cannot queue commands for a revoked host')

  if (!REMOTE_COMMAND_KINDS.includes(input.kind))
    throw new HttpError(422, `Command kind must be one of: ${REMOTE_COMMAND_KINDS.join(', ')}`)

  const payload = input.payload && typeof input.payload === 'object' ? { ...input.payload } : {}
  if (input.kind === 'scan_now') {
    const paths = Array.isArray(payload.paths)
      ? payload.paths.map(p => String(p).trim()).filter(Boolean)
      : typeof payload.path === 'string' && payload.path.trim()
        ? [payload.path.trim()]
        : []
    if (paths.length === 0)
      throw new HttpError(422, 'scan_now requires payload.path or payload.paths')
    payload.paths = paths
  }

  const cmd = HostCommand.create({
    hostId,
    kind: input.kind,
    payload: JSON.stringify(payload),
    status: 'pending',
    issuedBy: actor,
    reason: input.reason?.trim() || null,
    overrideSignature: false,
  })

  recordAudit({
    actor,
    action: `host.command.${input.kind}`,
    targetType: 'host',
    targetId: hostId,
    reason: input.reason?.trim() || null,
    metadata: { commandId: Number(cmd.id), kind: input.kind, payload },
  })

  return {
    id: Number(cmd.id),
    hostId,
    kind: input.kind,
    payload,
    status: 'pending' as const,
    issuedBy: actor,
    reason: input.reason?.trim() || null,
    createdAt: new Date().toISOString(),
  }
}

/** Return recent host command history with parsed payload and execution results (#60). */
export function listHostCommands(hostId: number, limit = 30) {
  const host = db.selectFrom('hosts').select(['id']).where('id', '=', hostId).first()
  if (!host)
    throw new HttpError(404, 'Host not found')

  const bounded = Math.max(1, Math.min(200, Math.trunc(limit)))
  const rows = db.selectFrom('host_commands')
    .selectAll()
    .where('host_id', '=', hostId)
    .orderBy('id', 'desc')
    .limit(bounded)
    .get() as Array<Record<string, unknown>>

  return rows.map(r => ({
    id: Number(r.id),
    hostId: Number(r.host_id),
    kind: String(r.kind),
    status: String(r.status),
    payload: parseJsonSafe<Record<string, unknown> | null>(r.payload, null),
    result: parseJsonSafe<Record<string, unknown> | null>(r.result, null),
    issuedBy: r.issued_by ? String(r.issued_by) : null,
    reason: r.reason ? String(r.reason) : null,
    deliveredAt: r.delivered_at ? String(r.delivered_at) : null,
    completedAt: r.completed_at ? String(r.completed_at) : null,
    createdAt: r.created_at ? String(r.created_at) : null,
  }))
}

/** List CVE exposures across the fleet, strictly KEV first, then CVSS desc (P10.09). */
export function listCveExposures(filter: { kevOnly?: boolean, cveId?: string, ecosystem?: string } = {}) {
  const hosts = db.selectFrom('hosts').select(['id', 'name', 'platform']).get() as Array<{ id: number, name: string, platform: string }>
  const hostMap = new Map<number, { name: string, platform: string }>()
  for (const h of hosts)
    hostMap.set(Number(h.id), { name: String(h.name), platform: String(h.platform) })

  let query = db.selectFrom('cve_exposures').selectAll()
  if (filter.kevOnly)
    query = query.where('kev', '=', true)
  if (filter.cveId)
    query = query.whereRaw(raw`lower(cve_id) = ${filter.cveId.toLowerCase()}`)
  if (filter.ecosystem)
    query = query.where('ecosystem', '=', filter.ecosystem)
  const rows = query.get() as Array<Record<string, unknown>>
  const patches = listVirtualPatches()
  const patchesByCve = new Map<string, typeof patches>()
  for (const patch of patches)
    patchesByCve.set(patch.cveId, [...patchesByCve.get(patch.cveId) ?? [], patch])

  const grouped = new Map<string, {
    cveId: string
    package: string
    ecosystem: string
    installedVersions: Set<string>
    fixedVersion: string | null
    cvss: number | null
    severity: Severity
    kev: boolean
    kevDueDate: string | null
    hosts: Array<{ hostId: number, hostName: string, installedVersion: string }>
  }>()

  for (const r of rows) {
    const kev = r.kev === true || r.kev === 1
    const cveId = String(r.cve_id)
    const pkg = String(r.package)
    const ecosystem = String(r.ecosystem)

    const key = `${cveId}::${pkg}::${ecosystem}`
    const hostId = Number(r.host_id)
    const installedVersion = String(r.installed_version)
    const entry = grouped.get(key)
    if (entry) {
      entry.installedVersions.add(installedVersion)
      entry.hosts.push({ hostId, hostName: hostMap.get(hostId)?.name ?? `host-${hostId}`, installedVersion })
      if (kev)
        entry.kev = true
      if (r.kev_due_date && !entry.kevDueDate)
        entry.kevDueDate = String(r.kev_due_date)
    }
    else {
      grouped.set(key, {
        cveId,
        package: pkg,
        ecosystem,
        installedVersions: new Set([installedVersion]),
        fixedVersion: r.fixed_version ? String(r.fixed_version) : null,
        cvss: r.cvss === null || r.cvss === undefined ? null : Number(r.cvss),
        severity: String(r.severity ?? 'medium') as Severity,
        kev,
        kevDueDate: r.kev_due_date ? String(r.kev_due_date) : null,
        hosts: [{ hostId, hostName: hostMap.get(hostId)?.name ?? `host-${hostId}`, installedVersion }],
      })
    }
  }

  const list = [...grouped.values()]
    .map(g => ({
      cveId: g.cveId,
      package: g.package,
      ecosystem: g.ecosystem,
      installedVersions: [...g.installedVersions],
      fixedVersion: g.fixedVersion,
      cvss: g.cvss,
      severity: g.severity,
      kev: g.kev,
      kevDueDate: g.kevDueDate,
      hostsAffected: g.hosts.length,
      hosts: g.hosts,
      virtualPatches: patchesByCve.get(g.cveId) ?? [],
    }))
    .sort((a, b) =>
      (Number(b.kev) - Number(a.kev))
      || ((b.cvss ?? -1) - (a.cvss ?? -1))
      || (severityRank(b.severity) - severityRank(a.severity))
      || a.cveId.localeCompare(b.cveId),
    )

  return { items: list, virtualPatches: patches }
}

/** Unified WAF console adapter payload combining ingested WafEvent history and graduation state (P10.10). */
/** How many of the newest WAF events the overview, and the exclusion preview, look at. */
export const WAF_EVENT_WINDOW = 1000

/**
 * The events an exclusion is previewed against: the window the overview reads, with only what
 * matching one needs.
 */
export function wafExclusionSamples(filter: { site?: string } = {}): WafExclusionSample[] {
  let query = db.selectFrom('waf_events').select(['site', 'rule_id', 'path', 'action'])
  if (filter.site)
    query = query.where('site', '=', filter.site)
  const rows = query.orderBy('id', 'desc').limit(WAF_EVENT_WINDOW).get() as Array<{ site: string, rule_id: number | null, path: string | null, action: string }>
  return rows.map(e => ({
    site: String(e.site),
    ruleId: e.rule_id === null || e.rule_id === undefined ? null : Number(e.rule_id),
    path: String(e.path ?? '/'),
    action: String(e.action),
  }))
}

export function getWafOverview(filter: { site?: string } = {}) {
  // Filter in the query, before the cap, so a quiet site's events are not crowded out by a busy one.
  let eventQuery = db.selectFrom('waf_events').selectAll()
  if (filter.site)
    eventQuery = eventQuery.where('site', '=', filter.site)
  const events = eventQuery.orderBy('id', 'desc').limit(WAF_EVENT_WINDOW).get() as Array<Record<string, unknown>>

  const siteNames = new Set<string>(events.map(e => String(e.site)))
  const gradRows = db.selectFrom('waf_graduations').selectAll().get() as Array<Record<string, unknown>>
  for (const g of gradRows) {
    if (!filter.site || String(g.site) === filter.site)
      siteNames.add(String(g.site))
  }

  const sites = [...siteNames].sort().map((site) => {
    const siteEvents = events.filter(e => String(e.site) === site)
    const grad = siteGraduation(site)
    const checklist = evaluateGraduationChecklist(grad)

    const ruleCounts = new Map<number, { ruleId: number, count: number, avgScore: number, samplePaths: Set<string>, messages: Set<string> }>()
    const scoreBuckets = { low: 0, medium: 0, high: 0, critical: 0 }

    for (const ev of siteEvents) {
      const score = Number(ev.anomaly_score ?? 0)
      if (score >= 15)
        scoreBuckets.critical++
      else if (score >= 10)
        scoreBuckets.high++
      else if (score >= 5)
        scoreBuckets.medium++
      else
        scoreBuckets.low++

      const rid = ev.rule_id === null || ev.rule_id === undefined ? null : Number(ev.rule_id)
      if (rid !== null) {
        const cur = ruleCounts.get(rid)
        const msgs = parseJsonSafe<string[]>(ev.messages, [])
        if (cur) {
          cur.avgScore = ((cur.avgScore * cur.count) + score) / (cur.count + 1)
          cur.count++
          cur.samplePaths.add(String(ev.path ?? '/'))
          for (const m of msgs)
            cur.messages.add(m)
        }
        else {
          ruleCounts.set(rid, {
            ruleId: rid,
            count: 1,
            avgScore: score,
            samplePaths: new Set([String(ev.path ?? '/')]),
            messages: new Set(msgs),
          })
        }
      }
    }

    const topRules = [...ruleCounts.values()]
      .sort((a, b) => b.count - a.count)
      .slice(0, 10)
      .map((r) => {
        const samplePaths = [...r.samplePaths].slice(0, 5)
        return {
          ruleId: r.ruleId,
          count: r.count,
          avgScore: Math.round(r.avgScore * 10) / 10,
          samplePaths,
          // An exclusion is a regex, so a sampled path is only a safe default
          // once it is escaped and anchored: `.`, `?` or `+` in a real path
          // would otherwise widen the exclusion beyond the path that fired.
          suggestedPathPattern: samplePaths[0] ? exactPathPattern(samplePaths[0]) : undefined,
          messages: [...r.messages].slice(0, 3),
        }
      })

    // False-positive candidates: rules firing repeatedly in detection mode on the same path with moderate score
    const fpCandidates = topRules
      .filter(r => r.count >= 2 && r.avgScore <= 10)
      .map(r => ({
        ruleId: r.ruleId,
        hits: r.count,
        suggestedPathPattern: r.suggestedPathPattern,
        sampleMessage: r.messages[0] ?? `Rule ${r.ruleId} logged ${r.count} times`,
      }))

    return {
      site,
      mode: grad.mode,
      paranoiaLevel: grad.paranoiaLevel,
      inboundThreshold: grad.inboundThreshold,
      outboundThreshold: grad.outboundThreshold,
      totalEvents: siteEvents.length,
      blocked: siteEvents.filter(e => e.action === 'blocked').length,
      logged: siteEvents.filter(e => e.action === 'logged').length,
      scoreBuckets,
      topRules,
      fpCandidates,
      exclusions: grad.exclusions,
      checklist,
      patch: renderExclusionConfigPatch({
        site,
        mode: grad.mode,
        paranoiaLevel: grad.paranoiaLevel,
        exclusions: grad.exclusions,
      }),
    }
  })

  const recentEvents = events.slice(0, 100).map(e => ({
    id: Number(e.id),
    eventId: String(e.event_id),
    hostId: Number(e.host_id),
    occurredAt: String(e.occurred_at ?? ''),
    site: String(e.site),
    ruleId: e.rule_id === null || e.rule_id === undefined ? null : Number(e.rule_id),
    anomalyScore: Number(e.anomaly_score ?? 0),
    action: String(e.action),
    clientIp: e.client_ip ? String(e.client_ip) : null,
    method: String(e.method),
    path: String(e.path),
    messages: parseJsonSafe<string[]>(e.messages, []),
  }))

  return { sites, recentEvents }
}

/** List signature feeds with coverage reports and MalwareBazaar opt-in status (P10.14). */
export function listSignatureFeeds(nowMs = Date.now()) {
  const rows = db.selectFrom('signature_feeds').selectAll().orderBy('id', 'asc').get() as Array<Record<string, unknown>>
  const settings = getSettingsSnapshot()

  const feeds = rows.map((f) => {
    const updatedAt = f.last_updated_at ? String(f.last_updated_at) : null
    const updatedMs = parseUtcMs(updatedAt)
    const ageHours = Number.isFinite(updatedMs)
      ? Math.max(0, Math.round((nowMs - updatedMs) / 3_600_000))
      : null
    return {
      id: Number(f.id),
      name: String(f.name),
      source: String(f.source),
      kind: f.kind ? String(f.kind) : null,
      version: f.version ? String(f.version) : null,
      enabled: f.source === 'malwarebazaar' ? settings.malwareBazaarEnabled : (f.enabled === true || f.enabled === 1),
      lastUpdatedAt: updatedAt,
      ageHours,
      sha256: f.sha256 ? String(f.sha256) : null,
      size: f.size === null || f.size === undefined ? null : Number(f.size),
      coverage: parseJsonSafe<Record<string, unknown> | null>(f.coverage, null),
    }
  })

  return {
    feeds,
    malwareBazaar: {
      enabled: settings.malwareBazaarEnabled,
      keyConfigured: settings.malwareBazaarKeyConfigured,
      termsAccepted: settings.malwareBazaarTermsAccepted,
      termsNotice: 'MalwareBazaar is opt-in, requires your own abuse.ch API key, and is governed by MalwareBazaar non-commercial terms.',
    },
  }
}

/**
 * Enable or disable MalwareBazaar opt-in feed (P10.14).
 * Strictly enforces that enabling requires an API key AND explicit acceptance of non-commercial terms.
 */
export async function configureMalwareBazaar(
  input: { enabled: boolean, apiKey?: string, termsAccepted?: boolean },
  actor: string,
) {
  const currentKey = await getSecretSetting('malwarebazaar_api_key')
  const nextKey = input.apiKey !== undefined ? input.apiKey.trim() : currentKey
  const termsAccepted = input.termsAccepted ?? getSetting('malwarebazaar_terms_accepted')

  if (input.enabled) {
    if (!nextKey || nextKey.length < 8)
      throw new HttpError(422, 'MalwareBazaar stays off until you enter your own API key (at least 8 characters).')
    if (!termsAccepted)
      throw new HttpError(422, 'You must acknowledge MalwareBazaar non-commercial terms before enabling the feed.')
  }

  setSetting('malwarebazaar_enabled', input.enabled, actor)
  if (input.apiKey !== undefined)
    await setSecretSetting('malwarebazaar_api_key', nextKey, actor)
  if (input.termsAccepted !== undefined)
    setSetting('malwarebazaar_terms_accepted', input.termsAccepted, actor)

  const mbRow = db.selectFrom('signature_feeds').selectAll().where('source', '=', 'malwarebazaar').first() as { id?: number } | undefined
  if (mbRow?.id) {
    db.updateTable('signature_feeds')
      .set({ enabled: input.enabled, updated_at: new Date().toISOString() })
      .where('id', '=', mbRow.id)
      .execute()
  }

  recordAudit({
    actor,
    action: input.enabled ? 'feed.malwarebazaar_enabled' : 'feed.malwarebazaar_disabled',
    targetType: 'signature_feed',
    targetId: 'malwarebazaar',
    metadata: { termsAccepted, keyConfigured: nextKey.length > 0 },
  })

  return getSettingsSnapshot()
}

/** List all policies and their host/role/platform assignments (P10.14). */
export function listPoliciesWithAssignments() {
  const policies = db.selectFrom('policies').selectAll().orderBy('id', 'asc').get() as Array<Record<string, unknown>>
  const assignments = db.selectFrom('policy_assignments').selectAll().get() as Array<Record<string, unknown>>

  return policies.map((p) => {
    const id = Number(p.id)
    return {
      id,
      name: String(p.name),
      description: p.description ? String(p.description) : null,
      surfaces: parseJsonSafe<string[]>(p.surfaces, []),
      exclusions: parseJsonSafe<string[]>(p.exclusions, []),
      failClosed: p.fail_closed === true || p.fail_closed === 1,
      limits: parseJsonSafe<Record<string, unknown>>(p.limits, {}),
      schedule: p.schedule ? String(p.schedule) : null,
      suppressions: parseJsonSafe<unknown[]>(p.suppressions, []),
      assignments: assignments
        .filter(a => Number(a.policy_id) === id)
        .map(a => ({
          id: Number(a.id),
          targetType: String(a.target_type),
          targetValue: String(a.target_value),
          assignedBy: a.assigned_by ? String(a.assigned_by) : null,
        })),
    }
  })
}

/** A policy sent in a request, or 422 naming everything wrong with it. */
export function policyFromRequest(raw: unknown): GuardianPolicy {
  try {
    return parsePolicy(raw)
  }
  catch (error) {
    throw new HttpError(422, error instanceof Error ? error.message : String(error))
  }
}

export function createPolicyRecord(raw: unknown, actor: string) {
  const parsed = policyFromRequest(raw)
  const existing = db.selectFrom('policies').select(['id']).where('name', '=', parsed.name).first()
  if (existing)
    throw new HttpError(409, `A policy named "${parsed.name}" already exists.`)

  const now = new Date().toISOString()
  db.insertInto('policies').values({
    name: parsed.name,
    description: parsed.description ?? null,
    surfaces: JSON.stringify(parsed.surfaces),
    exclusions: JSON.stringify(parsed.exclusions),
    fail_closed: parsed.failClosed,
    limits: JSON.stringify(parsed.limits),
    schedule: parsed.schedule,
    suppressions: JSON.stringify(parsed.suppressions),
    created_at: now,
    updated_at: now,
  }).execute()

  const created = db.selectFrom('policies').selectAll().where('name', '=', parsed.name).first() as Record<string, unknown>
  recordAudit({
    actor,
    action: 'policy.created',
    targetType: 'policy',
    targetId: Number(created.id),
    metadata: { name: parsed.name, failClosed: parsed.failClosed },
  })
  return listPoliciesWithAssignments().find(p => p.id === Number(created.id))!
}

export function diffPolicyRecord(policyId: number, nextRaw: unknown) {
  const current = listPoliciesWithAssignments().find(p => p.id === policyId)
  if (!current)
    throw new HttpError(404, 'Policy not found')
  // The stored policy is shown as it is, even one saved before a rule it now breaks, so it can
  // be corrected; the new one must be valid.
  const before = normalizePolicy(current)
  const after = policyFromRequest(nextRaw)
  return {
    before,
    after,
    changes: diffPolicies(before, after),
  }
}

/** Each active host's governing policy, or null when no assignment covers it. */
function governingPolicies(): Map<number, number | null> {
  const assignments = db.selectFrom('policy_assignments').selectAll().get() as Array<Record<string, unknown>>
  const hosts = db.selectFrom('hosts').selectAll().where('enrolment_state', '=', 'active').get() as Array<Record<string, unknown>>
  return new Map(hosts.map((h) => {
    const match = governingAssignment(h, assignments)
    return [Number(h.id), match ? Number(match.policy_id) : null]
  }))
}

/**
 * Queue a `policy_sync` for each host, so it fetches its policy again. A host that already has one
 * waiting gets no second: it fetches the policy as it stands when that one is delivered.
 */
function queuePolicySync(hostIds: Iterable<number>, actor: string, payload: Record<string, unknown>): number[] {
  const waiting = new Set((db.selectFrom('host_commands')
    .select(['host_id'])
    .where('kind', '=', 'policy_sync')
    .where('status', '=', 'pending')
    .get() as Array<{ host_id: unknown }>).map(r => Number(r.host_id)))
  const queued: number[] = []
  for (const hostId of hostIds) {
    if (waiting.has(hostId))
      continue
    HostCommand.create({
      hostId,
      kind: 'policy_sync',
      payload: JSON.stringify(payload),
      status: 'pending',
      issuedBy: actor,
      overrideSignature: false,
    })
    waiting.add(hostId)
    queued.push(hostId)
  }
  return queued
}

/** Run a change to assignments, then sync the hosts whose governing policy it changed. */
function reassigning(actor: string, policyId: number, change: () => void): number[] {
  const before = governingPolicies()
  change()
  const after = governingPolicies()
  const moved = [...after].filter(([hostId, governing]) => before.get(hostId) !== governing).map(([hostId]) => hostId)
  return queuePolicySync(moved, actor, { policyId })
}

function requirePolicy(policyId: number): Record<string, unknown> {
  const policy = db.selectFrom('policies').selectAll().where('id', '=', policyId).first() as Record<string, unknown> | undefined
  if (!policy)
    throw new HttpError(404, 'Policy not found')
  return policy
}

/** The target an assignment names, checked: an enrolled host's id, a role, a platform, or every host. */
function assignmentTarget(input: { targetType?: unknown, targetValue?: unknown }): { targetType: PolicyTargetType, targetValue: string } {
  const targetType = input.targetType as PolicyTargetType
  if (!POLICY_TARGET_TYPES.includes(targetType))
    throw new HttpError(422, `targetType must be one of ${POLICY_TARGET_TYPES.join(', ')}.`)
  if (targetType === 'all')
    return { targetType, targetValue: '*' }
  const targetValue = typeof input.targetValue === 'string' || typeof input.targetValue === 'number' ? String(input.targetValue).trim() : ''
  if (!targetValue)
    throw new HttpError(422, 'targetValue is required.')
  if (targetType === 'host') {
    const host = /^\d+$/.test(targetValue) ? db.selectFrom('hosts').select(['id']).where('id', '=', Number(targetValue)).first() : undefined
    if (!host)
      throw new HttpError(422, `No enrolled host has id "${targetValue}".`)
  }
  if (targetType === 'role' && !HOST_ROLES.includes(targetValue as typeof HOST_ROLES[number]))
    throw new HttpError(422, `role must be one of ${HOST_ROLES.join(', ')}.`)
  if (targetType === 'platform' && !HOST_PLATFORMS.includes(targetValue as typeof HOST_PLATFORMS[number]))
    throw new HttpError(422, `platform must be one of ${HOST_PLATFORMS.join(', ')}.`)
  return { targetType, targetValue }
}

/**
 * Save an edited policy and queue a sync to every host it governs. Renaming it onto another
 * policy's name is refused; an edit that changes nothing writes and syncs nothing.
 */
export function updatePolicyRecord(policyId: number, nextRaw: unknown, actor: string) {
  const { before, after, changes } = diffPolicyRecord(policyId, nextRaw)
  if (changes.length === 0)
    return { policy: listPoliciesWithAssignments().find(p => p.id === policyId)!, changes, syncedHosts: [] as number[] }
  if (after.name !== before.name) {
    const taken = db.selectFrom('policies').select(['id']).where('name', '=', after.name).first() as { id?: unknown } | undefined
    if (taken && Number(taken.id) !== policyId)
      throw new HttpError(409, `A policy named "${after.name}" already exists.`)
  }

  const now = new Date().toISOString()
  let syncedHosts: number[] = []
  db.transaction(() => {
    db.updateTable('policies')
      .set({
        name: after.name,
        description: after.description ?? null,
        surfaces: JSON.stringify(after.surfaces),
        exclusions: JSON.stringify(after.exclusions),
        fail_closed: after.failClosed,
        limits: JSON.stringify(after.limits),
        schedule: after.schedule,
        suppressions: JSON.stringify(after.suppressions),
        updated_at: now,
      })
      .where('id', '=', policyId)
      .execute()

    const governed = [...governingPolicies()].filter(([, governing]) => governing === policyId).map(([hostId]) => hostId)
    syncedHosts = queuePolicySync(governed, actor, { policyId })

    recordAudit({
      actor,
      action: 'policy.updated',
      targetType: 'policy',
      targetId: policyId,
      metadata: { changedFields: changes.map(c => c.field), previousName: before.name, syncedHosts: syncedHosts.length },
    })
  })
  return { policy: listPoliciesWithAssignments().find(p => p.id === policyId)!, changes, syncedHosts }
}

/**
 * Assign a policy to a host, a role, a platform or every host, replacing any policy that target
 * had, and sync the hosts whose governing policy that changes.
 */
export function assignPolicyRecord(policyId: number, input: { targetType?: unknown, targetValue?: unknown }, actor: string) {
  requirePolicy(policyId)
  const { targetType, targetValue } = assignmentTarget(input)

  const now = new Date().toISOString()
  db.transaction(() => {
    const syncedHosts = reassigning(actor, policyId, () => {
      const existing = db.selectFrom('policy_assignments')
        .selectAll()
        .where('target_type', '=', targetType)
        .where('target_value', '=', targetValue)
        .first() as { id?: number } | undefined
      if (existing?.id) {
        db.updateTable('policy_assignments')
          .set({ policy_id: policyId, assigned_by: actor, updated_at: now })
          .where('id', '=', existing.id)
          .execute()
      }
      else {
        db.insertInto('policy_assignments').values({
          policy_id: policyId,
          target_type: targetType,
          target_value: targetValue,
          assigned_by: actor,
          uuid: crypto.randomUUID(),
          created_at: now,
          updated_at: now,
        }).execute()
      }
    })

    recordAudit({
      actor,
      action: 'policy.assigned',
      targetType: 'policy',
      targetId: policyId,
      metadata: { targetType, targetValue, syncedHosts: syncedHosts.length },
    })
  })

  return listPoliciesWithAssignments().find(p => p.id === policyId)!
}

/** Remove one of a policy's assignments and sync the hosts that fall to another policy, or none. */
export function unassignPolicyRecord(policyId: number, assignmentId: number, actor: string) {
  requirePolicy(policyId)
  const assignment = db.selectFrom('policy_assignments').selectAll().where('id', '=', assignmentId).first() as Record<string, unknown> | undefined
  if (!assignment || Number(assignment.policy_id) !== policyId)
    throw new HttpError(404, 'This policy has no such assignment.')

  db.transaction(() => {
    const syncedHosts = reassigning(actor, policyId, () => {
      db.deleteFrom('policy_assignments').where('id', '=', assignmentId).execute()
    })
    recordAudit({
      actor,
      action: 'policy.unassigned',
      targetType: 'policy',
      targetId: policyId,
      metadata: { targetType: String(assignment.target_type), targetValue: String(assignment.target_value), syncedHosts: syncedHosts.length },
    })
  })

  return listPoliciesWithAssignments().find(p => p.id === policyId)!
}

/** Delete a policy that nothing is assigned to; one still assigned must be unassigned first. */
export function deletePolicyRecord(policyId: number, actor: string): { deleted: true, policyId: number } {
  const policy = requirePolicy(policyId)
  const assigned = db.selectFrom('policy_assignments').selectAll().where('policy_id', '=', policyId).get() as Array<Record<string, unknown>>
  if (assigned.length > 0) {
    const targets = assigned.map(a => `${String(a.target_type)} ${String(a.target_value)}`).join(', ')
    throw new HttpError(409, `Policy "${String(policy.name)}" is still assigned (${targets}); unassign it first.`)
  }
  db.transaction(() => {
    db.deleteFrom('policies').where('id', '=', policyId).execute()
    recordAudit({
      actor,
      action: 'policy.deleted',
      targetType: 'policy',
      targetId: policyId,
      metadata: { name: String(policy.name) },
    })
  })
  return { deleted: true, policyId }
}

export function listEnrolmentTokens() {
  const rows = db.selectFrom('enrolment_tokens').selectAll().orderBy('id', 'desc').limit(50).get() as Array<Record<string, unknown>>
  const nowMs = Date.now()
  return rows.map(r => ({
    id: Number(r.id),
    label: r.label ? String(r.label) : null,
    hostId: r.host_id ? Number(r.host_id) : null,
    usedAt: r.used_at ? String(r.used_at) : null,
    expiresAt: String(r.expires_at ?? ''),
    state: r.used_at ? 'used' : (parseUtcMs(String(r.expires_at ?? '')) >= nowMs ? 'active' : 'expired'),
    createdAt: String(r.created_at ?? ''),
  }))
}

export function revokeEnrolmentToken(tokenId: number, actor: string) {
  const row = db.selectFrom('enrolment_tokens').selectAll().where('id', '=', tokenId).first()
  if (!row)
    throw new HttpError(404, 'Enrolment token not found')
  db.deleteFrom('enrolment_tokens').where('id', '=', tokenId).execute()
  recordAudit({
    actor,
    action: 'enrolment_token.revoked',
    targetType: 'enrolment_token',
    targetId: tokenId,
  })
  return { revoked: true, tokenId }
}

/** Export detections as RFC 4180 CSV with CSV-injection protection. */
/** Detections as CSV rows, after a header line unless `header` is false (for a later page). */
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

export {
  addSiteExclusion,
  approveVirtualPatch,
  buildCorrelatedIncidents,
  graduateSiteToBlocking,
  listAuditLogs,
  listFederatedNodes,
  proposeVirtualPatchesForHost,
  rollbackSiteToDetection,
  rollbackVirtualPatch,
  updateSiteGraduationChecks,
}
export type { ParanoiaLevel }
