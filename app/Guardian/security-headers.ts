/**
 * Standard defensive HTTP response headers and cryptographic audit-log integrity hashing.
 */
import * as crypto from 'node:crypto'
import { walkAuditLogs } from './audit'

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
  let chain = '0'.repeat(64)
  let prevId = 0
  let monotonicIds = true
  const actionCounts: Record<string, number> = {}
  let totalRecords = 0
  let first: Record<string, unknown> | null = null
  let last: Record<string, unknown> | null = null

  for (const page of walkAuditLogs()) for (const r of page) {
    totalRecords++
    first ??= r
    last = r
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
    totalRecords,
    firstRecordId: first ? Number(first.id) : null,
    lastRecordId: last ? Number(last.id) : null,
    firstTimestamp: first ? String(first.created_at ?? '') : null,
    lastTimestamp: last ? String(last.created_at ?? '') : null,
    monotonicIds,
    chainDigestSha256: chain,
    actionCounts,
  }
}
