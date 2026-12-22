/**
 * Standard defensive HTTP response headers and cryptographic audit-log integrity hashing.
 */
import { type AuditChainVerification, verifyAuditLogChain, walkAuditLogs } from './audit'
import { utcIso } from '../../packages/core/src/time'

const GUARDIAN_SECURITY_HEADERS: Record<string, string> = {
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
  /** The chain head's hash: record it outside Guardian to anchor the log as it stands now. */
  chainDigestSha256: string
  actionCounts: Record<string, number>
  /** Every entry checked against the hash stored with it, and the chain against its head. */
  chain: AuditChainVerification
}

/**
 * Check the audit log's hash chain entry by entry against the hashes stored when each entry was
 * written, and summarize the log. A head recorded earlier that the current chain does not pass
 * through shows the log was rewritten, hashes and all.
 */
export function computeAuditLogIntegrity(nowMs = Date.now()): AuditIntegrityReport {
  const chain = verifyAuditLogChain()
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
  }

  return {
    checkedAt: new Date(nowMs).toISOString(),
    totalRecords,
    firstRecordId: first ? Number(first.id) : null,
    lastRecordId: last ? Number(last.id) : null,
    firstTimestamp: first ? (utcIso(first.created_at) ?? '') : null,
    lastTimestamp: last ? (utcIso(last.created_at) ?? '') : null,
    monotonicIds,
    chainDigestSha256: chain.head?.hash ?? '',
    actionCounts,
    chain,
  }
}
