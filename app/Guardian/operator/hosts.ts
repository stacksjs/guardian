/**
 * Enrolled hosts: their list and detail, finding suppression, removal, and remote commands.
 *
 * Part of the operator layer behind the dashboard pages and `/api/operator/*`: a page's server
 * script and its JSON endpoint call the same function, so both show the same thing. Every change
 * records an entry in the audit log (app/Guardian/audit.ts).
 */
import { HttpError } from '@stacksjs/error-handling'
import { POLICY_LIMITS } from '../../../packages/core/src/policy'
import { FINDING_CATEGORIES } from '../../../packages/core/src/report'
import { parseTimestampInput, utcIso } from '../../../packages/core/src/time'
import { recordAudit } from '../audit'
import { computeHostRiskFromRecords, computeHostRiskScore, isHostStale, isSuppressionActive, loadHostRiskRecords, riskRecordsFor } from '../risk-score'
import { flag, jsonColumn } from '../rows'
import { getSetting } from '../settings'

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
        lastSeenAt: utcIso(h.last_seen_at),
      },
      ...riskRecordsFor(loaded, id),
      staleThresholdMinutes: staleThreshold,
      nowMs,
    })

    const protection = jsonColumn<Record<string, unknown>>(h.protection, {})
    return {
      id,
      name: String(h.name),
      nodeId: String(h.node_id),
      platform: String(h.platform),
      role: String(h.role),
      enrolmentState: String(h.enrolment_state),
      agentVersion: h.agent_version ? String(h.agent_version) : null,
      databaseVersion: h.database_version ? String(h.database_version) : null,
      lastSeenAt: utcIso(h.last_seen_at),
      stale: risk.stale,
      staleMinutes: risk.staleMinutes,
      status: risk.status,
      score: risk.score,
      protection: {
        realtime: Boolean(protection.realtime),
        daemonHealthy: protection.daemonHealthy !== false && !risk.stale,
        // `baseline` detects the EICAR test file only; null when the agent has not said.
        coverage: typeof protection.coverage === 'string' ? protection.coverage : null,
        degradedReason: typeof protection.degradedReason === 'string' ? protection.degradedReason : null,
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
      details: jsonColumn(f.details, null),
      firstSeenAt: utcIso(f.first_seen_at) ?? '',
      lastSeenAt: utcIso(f.last_seen_at) ?? '',
      // Suppressed means in force now; an expired suppression leaves the finding open again.
      suppressed: isSuppressionActive(f, nowMs),
      suppressionReason: f.suppression_reason ? String(f.suppression_reason) : null,
      suppressionExpiresAt: utcIso(f.suppression_expires_at),
      suppressedBy: f.suppressed_by ? String(f.suppressed_by) : null,
      resolvedAt: utcIso(f.resolved_at),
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
    startedAt: utcIso(s.started_at) ?? '',
    finishedAt: utcIso(s.finished_at),
    files: Number(s.files ?? 0),
    bytes: Number(s.bytes ?? 0),
    infected: Number(s.infected ?? 0),
    errors: Number(s.errors ?? 0),
  }))

  const exposures = (db.selectFrom('cve_exposures').selectAll().where('host_id', '=', hostId).get() as Array<Record<string, unknown>>)
    .sort((a, b) => Number(flag(b.kev)) - Number(flag(a.kev)) || Number(b.cvss ?? 0) - Number(a.cvss ?? 0))

  const wafEvents = db.selectFrom('waf_events').selectAll().where('host_id', '=', hostId).orderBy('id', 'desc').limit(100).get() as Array<Record<string, unknown>>
  const sites = [...new Set(wafEvents.map(w => String(w.site)))]
  const commands = db.selectFrom('host_commands').selectAll().where('host_id', '=', hostId).orderBy('id', 'desc').limit(20).get() as Array<Record<string, unknown>>

  const { stale, minutesAgo } = isHostStale(utcIso(host.last_seen_at), getSetting('stale_host_minutes'), nowMs)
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
      lastSeenAt: utcIso(host.last_seen_at),
      stale,
      staleMinutes: minutesAgo,
      protection: jsonColumn<Record<string, unknown>>(host.protection, {}),
    },
    risk,
    findingsByCategory,
    scans,
    cveSummary: {
      total: exposures.length,
      kev: exposures.filter(e => flag(e.kev)).length,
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
      completedAt: utcIso(c.completed_at),
      createdAt: utcIso(c.created_at),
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
    payload: jsonColumn<Record<string, unknown> | null>(r.payload, null),
    result: jsonColumn<Record<string, unknown> | null>(r.result, null),
    issuedBy: r.issued_by ? String(r.issued_by) : null,
    reason: r.reason ? String(r.reason) : null,
    deliveredAt: utcIso(r.delivered_at),
    completedAt: utcIso(r.completed_at),
    createdAt: utcIso(r.created_at),
  }))
}
