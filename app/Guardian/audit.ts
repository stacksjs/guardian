/**
 * Immutable operator audit trail.
 *
 * Every operator mutation (enrolment token creation/revocation, host credential rotation/revocation,
 * quarantine restore/delete, finding suppression, policy edits, feed toggles, WAF exclusions,
 * virtual patches, and mode graduation/rollback) records an entry here.
 */
import { authenticatedUser } from '@stacksjs/auth/middleware'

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

/** Write an immutable audit record. */
export function recordAudit(input: AuditEntryInput): void {
  AuditLog.create({
    actor: input.actor.slice(0, 255),
    action: input.action.slice(0, 120),
    targetType: input.targetType.slice(0, 80),
    targetId: String(input.targetId).slice(0, 128),
    reason: input.reason ? input.reason.slice(0, 2000) : null,
    metadata: input.metadata ? JSON.stringify(input.metadata) : null,
  })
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
