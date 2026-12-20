/**
 * Automated telemetry retention pruning, audit-log archival export, and Postgres monthly
 * partition DDL generation (#55).
 *
 * Works identically on SQLite and Postgres by selecting expired primary keys and deleting
 * them in bounded batches so table locks stay short. `audit_logs` are never silently pruned;
 * operators export them via `exportAuditLogsArchive`.
 */
import { HttpError } from '@stacksjs/error-handling'
import { recordAudit } from './audit'
import { expireHostCommands } from './ingest'
import { parseUtcMs } from './risk-score'
import { getSetting } from './settings'

export interface RetentionPolicy {
  wafEventsDays: number
  scansDays: number
  detectionsDays: number
  hostCommandsDays: number
  batchSize: number
}

export interface PruneResult {
  executedAt: string
  policy: RetentionPolicy
  deleted: {
    wafEvents: number
    detections: number
    scans: number
    hostCommands: number
  }
  preserved: {
    heldQuarantineDetections: number
    activeScans: number
    auditLogsCount: number
  }
  batchesExecuted: number
}

export function getRetentionPolicy(): RetentionPolicy {
  return {
    wafEventsDays: Math.max(1, getSetting('retention_waf_events_days')),
    scansDays: Math.max(1, getSetting('retention_scans_days')),
    detectionsDays: Math.max(1, getSetting('retention_detections_days')),
    hostCommandsDays: Math.max(1, getSetting('retention_host_commands_days')),
    batchSize: Math.max(1, Math.min(5000, getSetting('retention_batch_size'))),
  }
}

function deleteIdsInBatches(table: string, ids: number[], batchSize: number): { deleted: number, batches: number } {
  let deleted = 0
  let batches = 0
  for (let i = 0; i < ids.length; i += batchSize) {
    const chunk = ids.slice(i, i + batchSize)
    if (chunk.length === 0)
      continue
    db.deleteFrom(table as any).where('id', 'in', chunk).execute()
    deleted += chunk.length
    batches++
  }
  return { deleted, batches }
}

const FINISHED_COMMAND_STATUSES = new Set(['completed', 'failed', 'expired', 'cancelled'])

function isOlderThan(iso: unknown, cutoffMs: number): boolean {
  const ts = parseUtcMs(iso ? String(iso) : null)
  return Number.isFinite(ts) && ts < cutoffMs
}

/**
 * Prune expired high-volume telemetry rows in bounded batches across `waf_events`,
 * `detections`, `scans`, and finished (completed, failed, expired or cancelled) `host_commands`.
 *
 * Safety guarantees:
 * - Never deletes `audit_logs`.
 * - Never deletes detections (or their parent scans) linked to a `held` quarantine item.
 * - Never deletes a host command still open (`pending` or `delivered`); one open past its
 *   deadline is first expired, and pruned once it is older than the retention window.
 */
export function pruneExpiredTelemetry(options: {
  nowMs?: number
  policy?: Partial<RetentionPolicy>
  actor?: string
} = {}): PruneResult {
  const nowMs = options.nowMs ?? Date.now()
  const base = getRetentionPolicy()
  const policy: RetentionPolicy = {
    wafEventsDays: Math.max(1, options.policy?.wafEventsDays ?? base.wafEventsDays),
    scansDays: Math.max(1, options.policy?.scansDays ?? base.scansDays),
    detectionsDays: Math.max(1, options.policy?.detectionsDays ?? base.detectionsDays),
    hostCommandsDays: Math.max(1, options.policy?.hostCommandsDays ?? base.hostCommandsDays),
    batchSize: Math.max(1, Math.min(5000, options.policy?.batchSize ?? base.batchSize)),
  }

  const dayMs = 86_400_000
  const wafCutoff = nowMs - policy.wafEventsDays * dayMs
  const detCutoff = nowMs - policy.detectionsDays * dayMs
  const scanCutoff = nowMs - policy.scansDays * dayMs
  const cmdCutoff = nowMs - policy.hostCommandsDays * dayMs

  let totalBatches = 0

  // 1. Prune expired waf_events
  const wafRows = db.selectFrom('waf_events').select(['id', 'occurred_at', 'created_at']).get() as Array<Record<string, unknown>>
  const expiredWafIds = wafRows
    .filter(r => isOlderThan(r.occurred_at ?? r.created_at, wafCutoff))
    .map(r => Number(r.id))
  const wafPrune = deleteIdsInBatches('waf_events', expiredWafIds, policy.batchSize)
  totalBatches += wafPrune.batches

  // 2. Identify detections pinned by active held quarantine items
  const heldQuarantine = db.selectFrom('quarantine_items').select(['detection_id', 'state']).get() as Array<Record<string, unknown>>
  const protectedDetectionIds = new Set<number>()
  for (const q of heldQuarantine) {
    if (String(q.state) === 'held' && q.detection_id)
      protectedDetectionIds.add(Number(q.detection_id))
  }

  // 3. Prune expired detections not pinned by held quarantine items
  const detRows = db.selectFrom('detections').select(['id', 'scan_id', 'created_at']).get() as Array<Record<string, unknown>>
  const expiredDetIds: number[] = []
  const survivingScanIds = new Set<number>()
  let heldProtectedCount = 0

  for (const d of detRows) {
    const id = Number(d.id)
    const scanId = Number(d.scan_id)
    if (protectedDetectionIds.has(id)) {
      heldProtectedCount++
      survivingScanIds.add(scanId)
      continue
    }
    if (isOlderThan(d.created_at, detCutoff)) {
      expiredDetIds.push(id)
    }
    else {
      survivingScanIds.add(scanId)
    }
  }

  // Detach any non-held quarantine items referencing detections we are about to prune.
  if (expiredDetIds.length > 0) {
    for (let i = 0; i < expiredDetIds.length; i += policy.batchSize) {
      const chunk = expiredDetIds.slice(i, i + policy.batchSize)
      db.deleteFrom('quarantine_items')
        .where('detection_id', 'in', chunk)
        .where('state', '!=', 'held')
        .execute()
    }
  }

  const detPrune = deleteIdsInBatches('detections', expiredDetIds, policy.batchSize)
  totalBatches += detPrune.batches

  // 4. Prune expired scans that have no remaining child detections
  const scanRows = db.selectFrom('scans').select(['id', 'finished_at', 'started_at', 'created_at']).get() as Array<Record<string, unknown>>
  const expiredScanIds: number[] = []
  let activeScansPreserved = 0

  for (const s of scanRows) {
    const id = Number(s.id)
    if (survivingScanIds.has(id)) {
      activeScansPreserved++
      continue
    }
    if (isOlderThan(s.finished_at ?? s.started_at ?? s.created_at, scanCutoff))
      expiredScanIds.push(id)
  }

  const scanPrune = deleteIdsInBatches('scans', expiredScanIds, policy.batchSize)
  totalBatches += scanPrune.batches

  // 5. Expire commands left open too long, then prune finished host_commands older than retention
  expireHostCommands(nowMs)
  const cmdRows = db.selectFrom('host_commands').select(['id', 'status', 'completed_at', 'updated_at', 'created_at']).get() as Array<Record<string, unknown>>
  const expiredCmdIds = cmdRows
    .filter(c => FINISHED_COMMAND_STATUSES.has(String(c.status)) && isOlderThan(c.completed_at ?? c.updated_at ?? c.created_at, cmdCutoff))
    .map(c => Number(c.id))
  const cmdPrune = deleteIdsInBatches('host_commands', expiredCmdIds, policy.batchSize)
  totalBatches += cmdPrune.batches

  // 6. Audit logs are NEVER pruned; count them for the summary
  const auditRows = db.selectFrom('audit_logs').select(['id']).get() as Array<{ id: number }>

  const result: PruneResult = {
    executedAt: new Date(nowMs).toISOString(),
    policy,
    deleted: {
      wafEvents: wafPrune.deleted,
      detections: detPrune.deleted,
      scans: scanPrune.deleted,
      hostCommands: cmdPrune.deleted,
    },
    preserved: {
      heldQuarantineDetections: heldProtectedCount,
      activeScans: activeScansPreserved,
      auditLogsCount: auditRows.length,
    },
    batchesExecuted: totalBatches,
  }

  recordAudit({
    actor: options.actor ?? 'system:retention',
    action: 'telemetry.pruned',
    targetType: 'retention',
    targetId: 'nightly',
    metadata: {
      deleted: result.deleted,
      batchesExecuted: result.batchesExecuted,
    },
  })

  return result
}

/**
 * Export audit logs as newline-delimited JSON (NDJSON) for cold archival storage without
 * ever deleting rows from `audit_logs`.
 */
export function exportAuditLogsArchive(options: { before?: string } = {}): { count: number, ndjson: string } {
  const rows = db.selectFrom('audit_logs').selectAll().orderBy('id', 'asc').get() as Array<Record<string, unknown>>
  const beforeMs = options.before ? parseUtcMs(options.before) : Number.NaN
  const filtered = Number.isFinite(beforeMs)
    ? rows.filter(r => isOlderThan(r.created_at, beforeMs))
    : rows

  const ndjson = filtered.map(r => JSON.stringify({
    id: Number(r.id),
    actor: String(r.actor),
    action: String(r.action),
    targetType: String(r.target_type),
    targetId: String(r.target_id),
    reason: r.reason ? String(r.reason) : null,
    metadata: r.metadata ?? null,
    createdAt: String(r.created_at ?? ''),
  })).join('\n')

  return {
    count: filtered.length,
    ndjson: ndjson.length > 0 ? `${ndjson}\n` : '',
  }
}

const PARTITIONABLE_TABLES = new Set(['waf_events', 'scans'])

/**
 * Generate idempotent Postgres declarative monthly RANGE partition DDL statements for
 * high-volume tables (`waf_events` or `scans`), plus drop SQL for expired partitions.
 */
export function buildPostgresMonthlyPartitionSql(options: {
  table?: 'waf_events' | 'scans'
  startMonth: string
  months: number
  dropOlderThanMonth?: string
}): { createStatements: string[], dropStatements: string[] } {
  const table = options.table ?? 'waf_events'
  if (!PARTITIONABLE_TABLES.has(table))
    throw new HttpError(422, `Table "${table}" is not partitionable`)

  const match = /^(\d{4})-(0[1-9]|1[0-2])$/.exec(options.startMonth)
  if (!match)
    throw new HttpError(422, 'startMonth must use YYYY-MM format')

  let year = Number(match[1])
  let month = Number(match[2])
  const count = Math.max(1, Math.min(36, Math.trunc(options.months)))

  const createStatements: string[] = []
  for (let i = 0; i < count; i++) {
    const mm = String(month).padStart(2, '0')
    const nextYear = month === 12 ? year + 1 : year
    const nextMonth = month === 12 ? 1 : month + 1
    const nextMm = String(nextMonth).padStart(2, '0')
    const partName = `${table}_${year}_${mm}`

    createStatements.push(
      `CREATE TABLE IF NOT EXISTS "${partName}" PARTITION OF "${table}" FOR VALUES FROM ('${year}-${mm}-01T00:00:00Z') TO ('${nextYear}-${nextMm}-01T00:00:00Z');`,
    )
    year = nextYear
    month = nextMonth
  }

  const dropStatements: string[] = []
  if (options.dropOlderThanMonth) {
    const dropMatch = /^(\d{4})-(0[1-9]|1[0-2])$/.exec(options.dropOlderThanMonth)
    if (!dropMatch)
      throw new HttpError(422, 'dropOlderThanMonth must use YYYY-MM format')
    const partName = `${table}_${dropMatch[1]}_${dropMatch[2]}`
    dropStatements.push(`DROP TABLE IF EXISTS "${partName}";`)
  }

  return { createStatements, dropStatements }
}
