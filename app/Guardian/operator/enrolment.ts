/**
 * Enrolment tokens: listing and revoking them.
 *
 * Part of the operator layer behind the dashboard pages and `/api/operator/*`: a page's server
 * script and its JSON endpoint call the same function, so both show the same thing. Every change
 * records an entry in the audit log (app/Guardian/audit.ts).
 */
import { HttpError } from '@stacksjs/error-handling'
import { recordAudit } from '../audit'
import { parseUtcMs } from '../risk-score'
import { utcIso } from '../../../packages/core/src/time'

export function listEnrolmentTokens() {
  const rows = db.selectFrom('enrolment_tokens').selectAll().orderBy('id', 'desc').limit(50).get() as Array<Record<string, unknown>>
  const nowMs = Date.now()
  return rows.map(r => ({
    id: Number(r.id),
    label: r.label ? String(r.label) : null,
    hostId: r.host_id ? Number(r.host_id) : null,
    usedAt: utcIso(r.used_at),
    expiresAt: utcIso(r.expires_at) ?? '',
    state: r.used_at ? 'used' : (parseUtcMs(r.expires_at) >= nowMs ? 'active' : 'expired'),
    createdAt: utcIso(r.created_at) ?? '',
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
