/**
 * Standard defensive HTTP response headers and cryptographic audit-log integrity hashing.
 */
import * as crypto from 'node:crypto'

export const GUARDIAN_SECURITY_HEADERS: Record<string, string> = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
}

export function applySecurityHeaders(headers: Record<string, string> = {}): Record<string, string> {
  return {
    ...GUARDIAN_SECURITY_HEADERS,
    ...headers,
  }
}

export interface AuditIntegrityReport {
  checkedAt: string
  totalRecords: number
  firstRecordId: number | null
  lastRecordId: number | null
  firstTimestamp: string | null
  lastTimestamp: string | null
  monotonicIds: boolean
  chainDigestSha256: string
  actionCounts: Record<string, number>
}

/**
 * Compute a deterministic SHA-256 hash chain over every immutable `audit_logs` row ordered by ID.
 * Comparing successive `chainDigestSha256` snapshots lets compliance teams detect retroactive edits.
 */
export function computeAuditLogIntegrity(nowMs = Date.now()): AuditIntegrityReport {
  const rows = db.selectFrom('audit_logs')
    .selectAll()
    .orderBy('id', 'asc')
    .get() as Array<Record<string, unknown>>

  let chain = '0'.repeat(64)
  let prevId = 0
  let monotonicIds = true
  const actionCounts: Record<string, number> = {}

  for (const r of rows) {
    const id = Number(r.id)
    if (id <= prevId)
      monotonicIds = false
    prevId = id

    const action = String(r.action ?? 'unknown')
    actionCounts[action] = (actionCounts[action] ?? 0) + 1

    const canonical = JSON.stringify([
      chain,
      id,
      String(r.actor ?? ''),
      action,
      String(r.target_type ?? ''),
      String(r.target_id ?? ''),
      r.reason ? String(r.reason) : null,
      String(r.created_at ?? ''),
    ])
    chain = crypto.createHash('sha256').update(canonical).digest('hex')
  }

  return {
    checkedAt: new Date(nowMs).toISOString(),
    totalRecords: rows.length,
    firstRecordId: rows.length > 0 ? Number(rows[0]!.id) : null,
    lastRecordId: rows.length > 0 ? Number(rows[rows.length - 1]!.id) : null,
    firstTimestamp: rows.length > 0 ? String(rows[0]!.created_at ?? '') : null,
    lastTimestamp: rows.length > 0 ? String(rows[rows.length - 1]!.created_at ?? '') : null,
    monotonicIds,
    chainDigestSha256: chain,
    actionCounts,
  }
}

export function sha256Text(content: string): string {
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex')
}
