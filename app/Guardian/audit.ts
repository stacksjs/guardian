/**
 * Immutable operator audit trail.
 *
 * Every operator mutation (enrolment token creation/revocation, host credential rotation/revocation,
 * quarantine restore/delete, finding suppression, policy edits, feed toggles, WAF exclusions,
 * virtual patches, and mode graduation/rollback) records an entry here.
 *
 * Entries form a hash chain, in the framework's audit chain format: each is written with its
 * place in the chain and a SHA-256 hash over every value it holds and the hash of the entry
 * before it, and the chain's head (the newest place and hash) is kept in `audit_chains`. An
 * entry edited, removed or inserted out of turn afterwards no longer verifies. Recording the head
 * somewhere the database cannot reach anchors it: a later head that does not extend it shows the
 * chain was rewritten.
 */
import { authenticatedUser } from '@stacksjs/auth/middleware'
import {
  AUDIT_CHAINS_TABLE,
  type AuditChainBreak,
  type AuditChainSpec,
  AuditChainWalker,
  auditChainGenesis,
  auditChainHash,
  canonicalAuditRow,
  getDatabaseDialect,
  sqlDateTime,
  sqliteWriteOptions,
} from '@stacksjs/database'

export interface AuditEntryInput {
  actor: string
  action: string
  targetType: string
  targetId: string | number
  reason?: string | null
  metadata?: Record<string, unknown> | null
}

/** Resolve the operator identity string from a request, falling back to 'system'. */
export async function resolveActor(request: any): Promise<string> {
  const user = await authenticatedUser(request).catch(() => null) as { email?: string, name?: string, id?: number } | null
  if (user?.email)
    return user.email
  if (user?.name)
    return user.name
  if (user?.id !== undefined)
    return `operator:${user.id}`
  return 'operator'
}

/** The audit log's chain, by its name in `audit_chains`. */
export const AUDIT_LOG_CHAIN = 'guardian_audit_logs'

/**
 * What an entry's hash covers: every value an entry holds. `id` is left out because the chain
 * place orders entries and the uuid names one; it is assigned by the database after the hash
 * is known, so the entry is written whole, in one statement, and never updated.
 */
export const AUDIT_LOG_CHAIN_SPEC: AuditChainSpec = {
  table: 'audit_logs',
  key: 'uuid',
  columns: [
    { name: 'uuid', kind: 'text' },
    { name: 'actor', kind: 'text' },
    { name: 'action', kind: 'text' },
    { name: 'target_type', kind: 'text' },
    { name: 'target_id', kind: 'text' },
    { name: 'reason', kind: 'text' },
    { name: 'metadata', kind: 'text' },
    { name: 'created_at', kind: 'datetime' },
  ],
  time: { column: 'created_at', kind: 'datetime' },
  order: ['chain_seq'],
}

interface ChainHead { seq: number, hash: string, anchorSeq: number, anchorHash: string, ready: boolean }

function toHead(row: Record<string, unknown> | undefined): ChainHead | null {
  if (!row)
    return null
  return { seq: Number(row.seq), hash: String(row.hash), anchorSeq: Number(row.anchor_seq), anchorHash: String(row.anchor_hash), ready: row.ready_at !== null && row.ready_at !== undefined }
}

function readHead(lock = false): ChainHead | null {
  let query = db.selectFrom(AUDIT_CHAINS_TABLE).selectAll().where('name', '=', AUDIT_LOG_CHAIN)
  // SQLite has one writer, taken by the transaction's IMMEDIATE start; elsewhere the head row is
  // locked, so two writers cannot both extend the same head.
  if (lock && getDatabaseDialect() !== 'sqlite')
    query = query.lockForUpdate()
  return toHead(query.first() as Record<string, unknown> | undefined)
}

/** Start the chain if it has no head, once, whichever writer gets there first. */
function ensureHead(): void {
  if (readHead())
    return
  const genesis = auditChainGenesis(AUDIT_LOG_CHAIN)
  try {
    db.insertInto(AUDIT_CHAINS_TABLE).values({
      name: AUDIT_LOG_CHAIN,
      seq: 0,
      hash: genesis,
      anchor_seq: 0,
      anchor_hash: genesis,
      ready_at: null,
      created_at: sqlDateTime(),
    }).execute()
  }
  catch (error) {
    // Another writer started it between the read and the insert.
    if (!readHead())
      throw error
  }
}

/**
 * Add the entries written before the chain started to it, oldest first, inside the transaction
 * that holds the head, and mark the chain ready. Runs once per database.
 */
function chainEarlierEntries(head: ChainHead): ChainHead {
  let { seq, hash } = head
  for (;;) {
    const rows = db.selectFrom('audit_logs').selectAll().where('chain_seq', 'is', null).orderBy('id', 'asc').limit(500).get() as Array<Record<string, unknown>>
    for (const row of rows) {
      seq++
      hash = auditChainHash(hash, AUDIT_LOG_CHAIN, seq, canonicalAuditRow(AUDIT_LOG_CHAIN_SPEC, row))
      db.updateTable('audit_logs').set({ chain_seq: seq, chain_hash: hash }).where('id', '=', Number(row.id)).execute()
    }
    if (rows.length < 500)
      break
  }
  db.updateTable(AUDIT_CHAINS_TABLE).set({ seq, hash, ready_at: sqlDateTime() }).where('name', '=', AUDIT_LOG_CHAIN).execute()
  return { ...head, seq, hash, ready: true }
}

/**
 * Write an immutable audit record as the next entry of the chain. The entry and the head move
 * together or not at all, inside the caller's transaction when there is one.
 */
export function recordAudit(input: AuditEntryInput, nowMs = Date.now()): void {
  ensureHead()
  db.transaction(() => {
    let head = readHead(true)
    if (!head)
      throw new Error('The audit chain has no head. Run `buddy migrate`.')
    if (!head.ready)
      head = chainEarlierEntries(head)

    const at = sqlDateTime(new Date(nowMs))
    const entry = {
      uuid: crypto.randomUUID(),
      actor: input.actor.slice(0, 255),
      action: input.action.slice(0, 120),
      target_type: input.targetType.slice(0, 80),
      target_id: String(input.targetId).slice(0, 128),
      reason: input.reason ? input.reason.slice(0, 2000) : null,
      metadata: input.metadata ? JSON.stringify(input.metadata) : null,
      created_at: at,
      updated_at: at,
    }
    const seq = head.seq + 1
    const hash = auditChainHash(head.hash, AUDIT_LOG_CHAIN, seq, canonicalAuditRow(AUDIT_LOG_CHAIN_SPEC, entry))
    db.insertInto('audit_logs').values({ ...entry, chain_seq: seq, chain_hash: hash }).execute()
    db.updateTable(AUDIT_CHAINS_TABLE).set({ seq, hash }).where('name', '=', AUDIT_LOG_CHAIN).execute()
  }, sqliteWriteOptions())
}

export interface AuditChainVerification {
  /** ok: every entry verifies. broken: one does not, or an entry is outside the chain. */
  status: 'ok' | 'broken' | 'unchained' | 'starting'
  /** Entries checked before the first that did not verify. */
  checked: number
  head: { seq: number, hash: string } | null
  anchor: { seq: number, hash: string } | null
  break: AuditChainBreak | null
  /** Entries with no place in the chain, which nothing written by Guardian leaves. */
  outside: number
}

/**
 * Check every entry from the chain's anchor to its head against its stored hash. Entries
 * recorded while it runs are past the head it read, and left for the next check.
 */
export function verifyAuditLogChain(pageSize = 1000): AuditChainVerification {
  const head = readHead()
  const outsideCount = (anchorSeq: number) => Number(db.selectFrom('audit_logs').where('chain_seq', 'is', null).count())
    + Number(db.selectFrom('audit_logs').where('chain_seq', '<=', anchorSeq).count())
  if (!head)
    return { status: 'unchained', checked: 0, head: null, anchor: null, break: null, outside: outsideCount(0) }

  const walker = new AuditChainWalker(AUDIT_LOG_CHAIN, head.anchorSeq, head.anchorHash)
  let after = head.anchorSeq
  for (;;) {
    const rows = db.selectFrom('audit_logs').selectAll()
      .where('chain_seq', '>', after)
      .where('chain_seq', '<=', head.seq)
      .orderBy('chain_seq', 'asc')
      .limit(pageSize)
      .get() as Array<Record<string, unknown>>
    let broken = false
    for (const row of rows) {
      if (walker.push(Number(row.chain_seq), row.uuid ? String(row.uuid) : null, row.chain_hash, canonicalAuditRow(AUDIT_LOG_CHAIN_SPEC, row))) {
        broken = true
        break
      }
    }
    if (broken || rows.length < pageSize)
      break
    after = Number(rows[rows.length - 1]!.chain_seq)
  }
  walker.end({ seq: head.seq, hash: head.hash })
  const outside = outsideCount(head.anchorSeq)
  return {
    status: !head.ready ? 'starting' : walker.broken || outside > 0 ? 'broken' : 'ok',
    checked: walker.checked,
    head: { seq: head.seq, hash: head.hash },
    anchor: { seq: head.anchorSeq, hash: head.anchorHash },
    break: walker.broken,
    outside,
  }
}

export interface AuditEntryRecord {
  id: number
  actor: string
  action: string
  targetType: string
  targetId: string
  reason: string | null
  metadata: Record<string, unknown> | null
  createdAt: string | null
}

/** List recent audit records, newest first. */
export function listAuditLogs(options: { action?: string, targetType?: string, limit?: number } = {}): AuditEntryRecord[] {
  const limit = Math.min(Math.max(options.limit ?? 100, 1), 500)
  let query = db.selectFrom('audit_logs').selectAll()
  if (options.action)
    query = query.where('action', '=', options.action)
  if (options.targetType)
    query = query.where('target_type', '=', options.targetType)
  const rows = query.orderBy('id', 'desc').limit(limit).get() as Array<Record<string, unknown>>
  return rows.map(row => ({
    id: Number(row.id),
    actor: String(row.actor),
    action: String(row.action),
    targetType: String(row.target_type),
    targetId: String(row.target_id),
    reason: row.reason ? String(row.reason) : null,
    metadata: parseJsonObject(row.metadata),
    createdAt: row.created_at ? String(row.created_at) : null,
  }))
}

function parseJsonObject(raw: unknown): Record<string, unknown> | null {
  if (!raw)
    return null
  if (typeof raw === 'object')
    return raw as Record<string, unknown>
  try {
    const parsed = JSON.parse(String(raw))
    return parsed && typeof parsed === 'object' ? parsed as Record<string, unknown> : null
  }
  catch {
    return null
  }
}

/** Every audit entry, oldest first, a page at a time, so reading the log holds one page. */
export function* walkAuditLogs(pageSize = 1000): Generator<Array<Record<string, unknown>>> {
  let after = 0
  for (;;) {
    const rows = db.selectFrom('audit_logs').selectAll().where('id', '>', after).orderBy('id', 'asc').limit(pageSize).get() as Array<Record<string, unknown>>
    if (rows.length === 0)
      return
    yield rows
    if (rows.length < pageSize)
      return
    after = Number(rows[rows.length - 1]!.id)
  }
}
