/**
 * Automated telemetry retention pruning, audit-log archival export, and Postgres monthly
 * partition DDL generation (#55).
 *
 * Works identically on SQLite and Postgres by selecting expired primary keys and deleting
 * them in bounded batches so table locks stay short. `audit_logs` are never silently pruned;
 * operators export them via `writeAuditLogsArchive`.
 */
import * as crypto from 'node:crypto'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { HttpError } from '@stacksjs/error-handling'
import { recordAudit, walkAuditLogs } from './audit'
import { expireHostCommands } from './ingest'
import { parseUtcMs } from './risk-score'
import { readSettings } from './settings'
import { utcIso } from '../../packages/core/src/time'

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
    /** Detections past retention, kept because a held quarantine item still needs them. */
    heldQuarantineDetections: number
    /** Scans past retention, kept because a detection still points at them. */
    activeScans: number
    /** Every audit log row, none of which is ever pruned. */
    auditLogsCount: number
  }
  batchesExecuted: number
}

export function getRetentionPolicy(): RetentionPolicy {
  const settings = readSettings()
  return {
    wafEventsDays: Math.max(1, settings.get('retention_waf_events_days')),
    scansDays: Math.max(1, settings.get('retention_scans_days')),
    detectionsDays: Math.max(1, settings.get('retention_detections_days')),
    hostCommandsDays: Math.max(1, settings.get('retention_host_commands_days')),
    batchSize: Math.max(1, Math.min(5000, settings.get('retention_batch_size'))),
  }
}

type Row = Record<string, unknown>

/**
 * Walk a table in id order, one page of `pageSize` rows at a time, so a prune holds one page in
 * memory however large the table has grown. `visit` returns the ids on the page to delete, which
 * are deleted before the next page is read.
 */
function pruneInPages(
  table: string,
  columns: string[],
  pageSize: number,
  visit: (rows: Row[]) => number[],
): { deleted: number, batches: number } {
  let deleted = 0
  let batches = 0
  let after = 0
  for (;;) {
    const rows = db.selectFrom(table as any)
      .select(['id', ...columns] as any)
      .where('id', '>', after)
      .orderBy('id', 'asc')
      .limit(pageSize)
      .get() as Row[]
    if (rows.length === 0)
      break
    after = Number(rows[rows.length - 1]!.id)
    const ids = visit(rows)
    if (ids.length > 0) {
      db.deleteFrom(table as any).where('id', 'in', ids).execute()
      deleted += ids.length
      batches++
    }
    if (rows.length < pageSize)
      break
  }
  return { deleted, batches }
}

const FINISHED_COMMAND_STATUSES = new Set(['completed', 'failed', 'expired', 'cancelled'])

function isOlderThan(value: unknown, cutoffMs: number): boolean {
  // The value itself, not String(value): Postgres returns a Date, whose String() form names no instant.
  const ts = parseUtcMs(value)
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

  // 1. Expired WAF events.
  const wafPrune = pruneInPages('waf_events', ['occurred_at', 'created_at'], policy.batchSize, rows =>
    rows.filter(r => isOlderThan(r.occurred_at ?? r.created_at, wafCutoff)).map(r => Number(r.id)))
  totalBatches += wafPrune.batches

  // 2. Expired detections, except those a held quarantine item still needs. Only held items are
  // loaded, and there are few of them.
  const protectedDetectionIds = new Set<number>(
    (db.selectFrom('quarantine_items').select(['detection_id']).where('state', '=', 'held').get() as Row[])
      .filter(q => q.detection_id !== null && q.detection_id !== undefined)
      .map(q => Number(q.detection_id)),
  )
  let heldProtectedCount = 0
  const detPrune = pruneInPages('detections', ['created_at'], policy.batchSize, (rows) => {
    const expired: number[] = []
    for (const d of rows) {
      if (!isOlderThan(d.created_at, detCutoff))
        continue
      if (protectedDetectionIds.has(Number(d.id)))
        heldProtectedCount++
      else
        expired.push(Number(d.id))
    }
    // A quarantine item that is not held goes with its detection.
    if (expired.length > 0) {
      db.deleteFrom('quarantine_items')
        .where('detection_id', 'in', expired)
        .where('state', '!=', 'held')
        .execute()
    }
    return expired
  })
  totalBatches += detPrune.batches

  // 3. Expired scans with no detection left.
  let activeScansPreserved = 0
  const scanPrune = pruneInPages('scans', ['finished_at', 'started_at', 'created_at'], policy.batchSize, (rows) => {
    const old = rows.filter(r => isOlderThan(r.finished_at ?? r.started_at ?? r.created_at, scanCutoff)).map(r => Number(r.id))
    if (old.length === 0)
      return []
    const stillUsed = new Set<number>(
      (db.selectFrom('detections').select(['scan_id']).where('scan_id', 'in', old).get() as Row[]).map(d => Number(d.scan_id)),
    )
    activeScansPreserved += stillUsed.size
    return old.filter(id => !stillUsed.has(id))
  })
  totalBatches += scanPrune.batches

  // 4. Expire commands left open too long, then prune finished commands older than retention.
  expireHostCommands(nowMs)
  const cmdPrune = pruneInPages('host_commands', ['status', 'completed_at', 'updated_at', 'created_at'], policy.batchSize, rows =>
    rows
      .filter(c => FINISHED_COMMAND_STATUSES.has(String(c.status)) && isOlderThan(c.completed_at ?? c.updated_at ?? c.created_at, cmdCutoff))
      .map(c => Number(c.id)))
  totalBatches += cmdPrune.batches

  // 5. Audit logs are never pruned; count them for the summary.
  const auditLogsCount = Number(db.selectFrom('audit_logs').count())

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
      auditLogsCount,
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

export interface AuditArchive {
  /** The NDJSON file; `openAuditArchive` streams it and removes it when done. */
  path: string
  count: number
  sha256: string
}

/**
 * Write the audit log, oldest first, as NDJSON to a private temporary file, hashing it as it is
 * written: the archive's digest and count head the response, so the whole archive has to exist
 * before any of it is sent, and a file holds it where memory would hold it whole. With `before`,
 * only entries recorded before that instant.
 */
export function writeAuditLogsArchive(options: { before?: string } = {}): AuditArchive {
  const beforeMs = options.before ? parseUtcMs(options.before) : Number.NaN
  if (options.before && !Number.isFinite(beforeMs))
    throw new HttpError(422, 'before must be a date or an ISO-8601 instant')
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-audit-'))
  const file = path.join(dir, 'audit-logs.ndjson')
  const fd = fs.openSync(file, 'wx', 0o600)
  const hash = crypto.createHash('sha256')
  let count = 0
  try {
    for (const page of walkAuditLogs()) {
      const lines: string[] = []
      for (const r of page) {
        if (Number.isFinite(beforeMs) && !isOlderThan(r.created_at, beforeMs))
          continue
        lines.push(`${JSON.stringify({
          id: Number(r.id),
          actor: String(r.actor),
          action: String(r.action),
          targetType: String(r.target_type),
          targetId: String(r.target_id),
          reason: r.reason ? String(r.reason) : null,
          metadata: r.metadata ?? null,
          createdAt: utcIso(r.created_at) ?? '',
          uuid: r.uuid ? String(r.uuid) : null,
          chainSeq: r.chain_seq === null || r.chain_seq === undefined ? null : Number(r.chain_seq),
          chainHash: r.chain_hash ? String(r.chain_hash) : null,
        })}\n`)
      }
      if (lines.length === 0)
        continue
      const chunk = Buffer.from(lines.join(''), 'utf8')
      fs.writeSync(fd, chunk)
      hash.update(chunk)
      count += lines.length
    }
  }
  catch (error) {
    fs.closeSync(fd)
    fs.rmSync(dir, { recursive: true, force: true })
    throw error
  }
  fs.closeSync(fd)
  return { path: file, count, sha256: hash.digest('hex') }
}

/** A stream of an archive's file that removes the file once it is read or abandoned. */
export function openAuditArchive(archive: AuditArchive): ReadableStream<Uint8Array> {
  const reader = Bun.file(archive.path).stream().getReader()
  let removed = false
  const remove = () => {
    if (removed)
      return
    removed = true
    fs.rmSync(path.dirname(archive.path), { recursive: true, force: true })
  }
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const { done, value } = await reader.read()
        if (done) {
          controller.close()
          remove()
          return
        }
        controller.enqueue(value)
      }
      catch (error) {
        remove()
        controller.error(error)
      }
    },
    async cancel(reason) {
      await reader.cancel(reason)
      remove()
    },
  })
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
