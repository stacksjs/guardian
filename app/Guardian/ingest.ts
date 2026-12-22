/**
 * Host enrolment and report ingest.
 *
 * Hosts (Stacks boxes running zavd, desktops running the Guardian app) enrol once with a
 * single-use token an operator created, and receive a long-lived credential. Only SHA-256 hashes
 * of tokens and credentials are stored. Every ingest batch is idempotent, so an agent that lost a
 * response can resend it safely:
 *
 * - scans: keyed by the client's `scanKey`; a replayed scan is skipped with its detections
 * - findings: upserted by `findingKey`, so a repeated check moves `lastSeenAt` forward
 * - CVE exposure: each inventory run replaces the host's whole set
 * - WAF events: appended, deduplicated by the engine's event id
 *
 * Quarantined samples are never uploaded: hashes and metadata only.
 */
import { createHash } from 'node:crypto'
import { HttpError } from '@stacksjs/error-handling'
import { FINDING_CATEGORIES, HOST_PLATFORMS, HOST_ROLES, PACKAGE_ECOSYSTEMS } from '../../packages/core/src/report'
import { notifyAlertSafely } from './alerts'
import { recordAudit } from './audit'
import { isSuppressionActive, parseUtcMs } from './risk-score'
import { type FeedKeyInfo, feedKeyInfo } from './feed'
import { SEVERITIES, type Severity } from './severity'
import { flag, jsonArray, jsonObject } from './rows'
import { utcIso } from '../../packages/core/src/time'

const ENROLMENT_PREFIX = 'gde_'
const CREDENTIAL_PREFIX = 'gdh_'
/** Largest batch any ingest endpoint accepts. */
const MAX_BATCH = 10_000

function randomSecret(prefix: string): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32))
  return prefix + Buffer.from(bytes).toString('base64url')
}

function hashSecret(secret: string): string {
  return new Bun.CryptoHasher('sha256').update(secret).digest('hex')
}

function now(): string {
  return new Date().toISOString()
}

function fail(status: number, message: string): never {
  throw new HttpError(status, message)
}

function text(value: unknown, field: string, max: number, required = true): string | null {
  if (value === undefined || value === null || value === '') {
    if (required)
      fail(422, `${field} is required`)
    return null
  }
  if (typeof value !== 'string')
    fail(422, `${field} must be a string`)
  if (value.length > max)
    fail(422, `${field} is longer than ${max} characters`)
  return value
}

const INSTANT = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?(Z|[+-]\d{2}:?\d{2})$/i
// Date.UTC reads years 0-99 as 1900-1999, so the range starts where that cannot matter.
const FIRST_INSTANT = Date.UTC(1900, 0, 1)
const LAST_INSTANT = Date.UTC(9999, 11, 31, 23, 59, 59, 999)

/**
 * An RFC 3339 date-time with an explicit zone, as the UTC instant it names
 * (`YYYY-MM-DDTHH:MM:SS.sssZ`), or null when `value` is not one.
 *
 * Stored as given, the databases disagreed. A model write converts an offset itself, but the raw
 * WAF-event insert does not, and Postgres `timestamp` drops the offset, so `06:00-05:00` landed
 * five hours off. Postgres failed a batch holding a non-date with a 500 while SQLite stored the
 * text, and both kept dates that do not exist. A time without a zone is refused rather than read
 * in the server's zone, and so is a date that does not exist (February 30th, hour 24, second 60)
 * or falls outside 1900 to 9999.
 */
export function parseInstant(value: string): string | null {
  const m = INSTANT.exec(value)
  if (!m)
    return null
  const [year, month, day, hour, minute, second] = m.slice(1, 7).map(part => Number(part ?? 0)) as number[]
  const daysInMonth = new Date(Date.UTC(year!, month!, 0)).getUTCDate()
  if (month! < 1 || month! > 12 || day! < 1 || day! > daysInMonth || hour! > 23 || minute! > 59 || second! > 59)
    return null
  const zone = m[8]!.toUpperCase()
  const offset = zone === 'Z' ? 0 : (zone[0] === '-' ? -1 : 1) * (Number(zone.slice(1, 3)) * 60 + Number(zone.slice(-2)))
  if (zone !== 'Z' && (Number(zone.slice(1, 3)) > 23 || Number(zone.slice(-2)) > 59))
    return null
  const ms = Date.UTC(year!, month! - 1, day!, hour!, minute!, second!, Number((m[7] ?? '0').padEnd(3, '0').slice(0, 3))) - offset * 60_000
  if (year! < 1900 || ms < FIRST_INSTANT || ms > LAST_INSTANT)
    return null
  return new Date(ms).toISOString()
}

/** A required or optional client timestamp, normalised to UTC (see `parseInstant`). */
function instant(value: unknown, field: string, required = true): string | null {
  const raw = text(value, field, 40, required)
  if (raw === null)
    return null
  return parseInstant(raw) ?? fail(422, `${field} must be an RFC 3339 date-time with a zone, such as 2026-11-17T10:00:00Z`)
}

function int(value: unknown, field: string, fallback = 0): number {
  if (value === undefined || value === null)
    return fallback
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0)
    fail(422, `${field} must be a non-negative integer`)
  return value
}

function oneOf<T extends string>(value: unknown, field: string, allowed: readonly T[], fallback?: T): T {
  if ((value === undefined || value === null) && fallback !== undefined)
    return fallback
  if (typeof value !== 'string' || !allowed.includes(value as T))
    fail(422, `${field} must be one of ${allowed.join(', ')}`)
  return value as T
}

function list(value: unknown, field: string): unknown[] {
  if (!Array.isArray(value))
    fail(422, `${field} must be an array`)
  if (value.length > MAX_BATCH)
    fail(413, `${field} has more than ${MAX_BATCH} entries`)
  return value
}

/** How long an enrolment token may live: an hour at least, thirty days at most. */
const ENROLMENT_TOKEN_TTL_HOURS = { min: 1, max: 720, default: 24 } as const

/** An operator's request for an enrolment token, checked: an optional label and a lifetime in hours. */
export function parseEnrolmentTokenRequest(body: unknown): { label: string | null, ttlHours: number } {
  if (typeof body !== 'object' || body === null || Array.isArray(body))
    fail(422, 'The request must be a JSON object')
  const input = body as Record<string, unknown>
  const label = text(input.label, 'label', 120, false)
  const ttlHours = input.ttlHours === undefined ? ENROLMENT_TOKEN_TTL_HOURS.default : enrolmentTokenTtl(input.ttlHours)
  return { label, ttlHours }
}

function enrolmentTokenTtl(value: unknown): number {
  const { min, max } = ENROLMENT_TOKEN_TTL_HOURS
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max)
    fail(422, `ttlHours must be a whole number from ${min} to ${max}`)
  return value
}

/** Create a single-use enrolment token. The plaintext is returned once and never stored. */
export function createEnrolmentToken(label: string | null = null, ttlHours: number = ENROLMENT_TOKEN_TTL_HOURS.default): string {
  enrolmentTokenTtl(ttlHours)
  const token = randomSecret(ENROLMENT_PREFIX)
  EnrolmentToken.create({
    tokenHash: hashSecret(token),
    label,
    expiresAt: new Date(Date.now() + ttlHours * 3_600_000).toISOString(),
  })
  return token
}

export interface EnrolInput {
  token: unknown
  name: unknown
  platform: unknown
  role?: unknown
  agentVersion?: unknown
  nodeId?: unknown
}

export interface Enrolment {
  hostId: number
  nodeId: string
  /** Shown once. */
  credential: string
  /**
   * The feed signing key the host pins for verifying rule packs and the CVE index (see
   * app/Guardian/feed.ts), delivered over this token-authenticated exchange so it is never taken
   * from a feed response. Null when this server does not publish feeds.
   */
  feedKey: FeedKeyInfo | null
}

/**
 * Exchange an enrolment token for a host and its credential (shown once). A name held by a revoked
 * host is enrolled again into that host, which keeps its history and node id unless the agent
 * names another; a name held by a host that is not revoked, or a node id another host holds, is a
 * conflict.
 */
export function enrolHost(input: EnrolInput): Enrolment {
  const token = text(input.token, 'token', 128)!
  const name = text(input.name, 'name', 255)!
  const platform = oneOf(input.platform, 'platform', HOST_PLATFORMS)
  const role = oneOf(input.role, 'role', HOST_ROLES, 'server')
  const agentVersion = text(input.agentVersion, 'agentVersion', 40, false)
  const requestedNodeId = text(input.nodeId, 'nodeId', 64, false)

  // Read before the token is spent, so a misconfigured key cannot burn a single-use token.
  const feedKey = feedKeyInfo()
  const credential = randomSecret(CREDENTIAL_PREFIX)
  return db.transaction(() => {
    const record = EnrolmentToken.where('token_hash', hashSecret(token)).first()
    if (!record || record.usedAt)
      fail(401, 'Enrolment token is not valid')
    if (!(parseUtcMs(record.expiresAt) >= Date.now()))
      fail(401, 'Enrolment token has expired')
    const previous = Host.where('name', name).first()
    if (previous && previous.enrolmentState !== 'revoked')
      fail(409, `A host named ${name} is already enrolled`)
    // A host enrolled before node ids existed has none to keep, and gets one now.
    const nodeId = requestedNodeId ?? (previous?.nodeId ? String(previous.nodeId) : crypto.randomUUID())
    const nodeOwner = Host.where('node_id', nodeId).first()
    if (nodeOwner && nodeOwner.id !== previous?.id)
      fail(409, `Node id ${nodeId} already belongs to host ${String(nodeOwner.name)}`)

    const enrolled = {
      platform,
      role,
      nodeId,
      agentVersion,
      enrolmentState: 'active',
      credentialHash: hashSecret(credential),
      credentialRotatedAt: now(),
      lastSeenAt: now(),
    } as const
    let host
    if (previous) {
      const revokedAt = utcIso(previous.revokedAt)
      previous.update({ ...enrolled, revokedAt: null })
      host = previous
      recordAudit({
        actor: 'system:enrolment',
        action: 'host.re_enrolled',
        targetType: 'host',
        targetId: host.id as number,
        metadata: { name, revokedAt, tokenId: record.id },
      })
    }
    else {
      host = Host.create({ name, ...enrolled })
    }
    record.update({ usedAt: now(), hostId: host.id })
    return { hostId: host.id as number, nodeId, credential, feedKey }
  })
}

/** The active host a bearer credential belongs to, or null (unknown, revoked or malformed). */
export function authenticateHost(credential: string | null | undefined): ReturnType<typeof Host.find> | null {
  if (!credential || !credential.startsWith(CREDENTIAL_PREFIX) || credential.length > 128)
    return null
  const host = Host.where('credential_hash', hashSecret(credential)).first()
  if (!host || host.revokedAt || host.enrolmentState !== 'active')
    return null
  return host
}

/** Issue a new credential; the old one stops working immediately. */
export function rotateCredential(hostId: number): string {
  const credential = randomSecret(CREDENTIAL_PREFIX)
  const host = Host.find(hostId) ?? fail(404, 'Host not found')
  host.update({ credentialHash: hashSecret(credential), credentialRotatedAt: now() })
  return credential
}

export function revokeHost(hostId: number): void {
  const host = Host.find(hostId) ?? fail(404, 'Host not found')
  db.transaction(() => {
    host.update({ revokedAt: now(), enrolmentState: 'revoked' })
    // A revoked host can no longer collect its commands, so none of them is still waiting.
    closeOpenCommands(hostId, 'cancelled', 'The host was revoked before it carried this out.')
  })
}

/** How long a command may wait for its host to collect it. */
export const HOST_COMMAND_DELIVERY_TTL_MS = 7 * 24 * 60 * 60_000
/** How long a host has to report on a command it collected. */
export const HOST_COMMAND_ACK_TTL_MS = 24 * 60 * 60_000

const OPEN_COMMAND_STATUSES = ['pending', 'delivered'] as const

function closeOpenCommands(hostId: number, status: 'expired' | 'cancelled', reason: string, ids?: number[]): void {
  if (ids && ids.length === 0)
    return
  const timestamp = now()
  let query = db.updateTable('host_commands')
    .set({ status, result: JSON.stringify({ error: reason }), completed_at: timestamp, updated_at: timestamp })
    .where('host_id', '=', hostId)
    .where('status', 'in', [...OPEN_COMMAND_STATUSES])
  if (ids)
    query = query.where('id', 'in', ids)
  query.execute()
}

/**
 * Expire commands that waited too long: one no host collected within a week, or one a host
 * collected and never reported on within a day. Without this a stale command stays open for
 * ever, and a host that crashes while running one is handed it again on every poll.
 */
export function expireHostCommands(nowMs = Date.now(), hostId?: number): number {
  let query = db.selectFrom('host_commands')
    .select(['id', 'host_id', 'status', 'created_at', 'delivered_at'])
    .where('status', 'in', [...OPEN_COMMAND_STATUSES])
  if (hostId !== undefined)
    query = query.where('host_id', '=', hostId)
  const rows = query.get() as Array<{ id: number, host_id: number, status: string, created_at: unknown, delivered_at: unknown }>
  const byHost = new Map<number, number[]>()
  for (const row of rows) {
    const deliveredMs = parseUtcMs(row.delivered_at)
    const createdMs = parseUtcMs(row.created_at)
    const stale = row.status === 'delivered' && Number.isFinite(deliveredMs)
      ? nowMs - deliveredMs > HOST_COMMAND_ACK_TTL_MS
      : Number.isFinite(createdMs) && nowMs - createdMs > HOST_COMMAND_DELIVERY_TTL_MS
    if (stale)
      byHost.set(Number(row.host_id), [...(byHost.get(Number(row.host_id)) ?? []), Number(row.id)])
  }
  let expired = 0
  db.transaction(() => {
    for (const [host, ids] of byHost) {
      closeOpenCommands(host, 'expired', 'The host did not carry this out in time.', ids)
      expired += ids.length
    }
  })
  return expired
}

type HostRow = NonNullable<ReturnType<typeof authenticateHost>>

export function heartbeat(host: HostRow, body: { agentVersion?: unknown, databaseVersion?: unknown, protection?: unknown }): { pendingCommands: HostCommandDto[] } {
  host.update({
    agentVersion: text(body.agentVersion, 'agentVersion', 40, false) ?? host.agentVersion,
    databaseVersion: text(body.databaseVersion, 'databaseVersion', 40, false) ?? host.databaseVersion,
    protection: body.protection === undefined ? host.protection : JSON.stringify(body.protection),
    lastSeenAt: now(),
  })
  return { pendingCommands: listPendingCommandsForHost(host.id as number) }
}

export interface HostCommandDto {
  id: number
  kind: 'quarantine_restore' | 'quarantine_delete' | 'policy_sync' | 'scan_now' | 'feed_update'
  payload: Record<string, unknown> | null
  status: 'pending' | 'delivered' | 'completed' | 'failed' | 'expired' | 'cancelled'
  overrideSignature: boolean
  reason: string | null
  issuedBy: string | null
  createdAt: string | null
}

/** Return queued commands for a host without marking them delivered yet. */
export function listPendingCommandsForHost(hostId: number): HostCommandDto[] {
  expireHostCommands(Date.now(), hostId)
  const rows = db.selectFrom('host_commands')
    .selectAll()
    .where('host_id', '=', hostId)
    .where('status', 'in', ['pending', 'delivered'])
    .orderBy('id', 'asc')
    .get() as Array<Record<string, unknown>>
  return rows.map(r => ({
    id: Number(r.id),
    kind: String(r.kind) as HostCommandDto['kind'],
    payload: jsonObject(r.payload),
    status: String(r.status) as HostCommandDto['status'],
    overrideSignature: flag(r.override_signature),
    reason: r.reason ? String(r.reason) : null,
    issuedBy: r.issued_by ? String(r.issued_by) : null,
    createdAt: utcIso(r.created_at),
  }))
}

/** Fetch pending commands for an authenticated host and mark pending ones delivered. */
export function pollHostCommands(host: HostRow): HostCommandDto[] {
  const hostId = host.id as number
  const commands = listPendingCommandsForHost(hostId)
  const timestamp = now()
  db.transaction(() => {
    for (const cmd of commands) {
      if (cmd.status === 'pending') {
        db.updateTable('host_commands')
          .set({ status: 'delivered', delivered_at: timestamp, updated_at: timestamp })
          .where('id', '=', cmd.id)
          .execute()
        cmd.status = 'delivered'
      }
    }
  })
  host.update({ lastSeenAt: timestamp })
  return commands
}

/** Acknowledge a host command execution result and synchronize QuarantineItem state when applicable. */
export function ackHostCommand(
  host: HostRow,
  commandId: number,
  body: { status?: unknown, result?: unknown },
): { id: number, status: 'completed' | 'failed' } {
  const hostId = host.id as number
  const status = oneOf(body.status, 'status', ['completed', 'failed'] as const)
  const row = db.selectFrom('host_commands')
    .selectAll()
    .where('id', '=', commandId)
    .where('host_id', '=', hostId)
    .first() as Record<string, unknown> | undefined
  if (!row)
    fail(404, 'Host command not found')

  const current = String(row.status)
  if (!(OPEN_COMMAND_STATUSES as readonly string[]).includes(current)) {
    // The same report again is a retry of an ack whose answer was lost: it changes nothing.
    if (current === status)
      return { id: commandId, status }
    fail(409, `Host command ${commandId} is already ${current}.`)
  }

  const timestamp = now()
  db.transaction(() => {
    db.updateTable('host_commands')
      .set({
        status,
        result: body.result === undefined ? null : JSON.stringify(body.result),
        completed_at: timestamp,
        updated_at: timestamp,
      })
      .where('id', '=', commandId)
      .execute()

    if (status === 'completed') {
      const payload = jsonObject(row.payload)
      const quarantineItemId = payload?.quarantineItemId ? Number(payload.quarantineItemId) : null
      if (quarantineItemId && row.kind === 'quarantine_restore') {
        db.updateTable('quarantine_items')
          .set({ state: 'restored', restored_at: timestamp, updated_at: timestamp })
          .where('id', '=', quarantineItemId)
          .execute()
      }
      else if (quarantineItemId && row.kind === 'quarantine_delete') {
        db.updateTable('quarantine_items')
          .set({ state: 'deleted', deleted_at: timestamp, updated_at: timestamp })
          .where('id', '=', quarantineItemId)
          .execute()
      }
    }
  })

  host.update({ lastSeenAt: timestamp })
  return { id: commandId, status }
}

export const POLICY_TARGET_TYPES = ['host', 'role', 'platform', 'all'] as const
export type PolicyTargetType = typeof POLICY_TARGET_TYPES[number]

/**
 * The assignment that governs a host: one naming the host, else its role's, its platform's, then
 * the one for every host. Policy pages, syncs and the host's own fetch all go by this.
 */
export function governingAssignment<T extends { target_type?: unknown, target_value?: unknown }>(
  host: { id?: unknown, role?: unknown, platform?: unknown },
  assignments: readonly T[],
): T | undefined {
  return assignments.find(a => a.target_type === 'host' && String(a.target_value) === String(host.id))
    ?? assignments.find(a => a.target_type === 'role' && String(a.target_value) === String(host.role))
    ?? assignments.find(a => a.target_type === 'platform' && String(a.target_value) === String(host.platform))
    ?? assignments.find(a => a.target_type === 'all')
}

/** Effective policy plus active (unexpired) finding suppressions assigned to an enrolled host. */
export function resolveHostPolicy(host: HostRow): {
  policy: Record<string, unknown> | null
  suppressions: Array<{ findingKey: string, check: string, reason: string | null, expiresAt: string | null }>
} {
  const hostId = host.id as number
  const assignments = db.selectFrom('policy_assignments').selectAll().get() as Array<Record<string, unknown>>
  const match = governingAssignment({ id: hostId, role: host.role, platform: host.platform }, assignments)

  let policy: Record<string, unknown> | null = null
  if (match?.policy_id) {
    const row = db.selectFrom('policies').selectAll().where('id', '=', Number(match.policy_id)).first() as Record<string, unknown> | undefined
    if (row) {
      policy = {
        id: Number(row.id),
        name: String(row.name),
        description: row.description ? String(row.description) : null,
        surfaces: jsonArray(row.surfaces),
        exclusions: jsonArray(row.exclusions),
        failClosed: flag(row.fail_closed),
        limits: jsonObject(row.limits) ?? {},
        schedule: row.schedule ? String(row.schedule) : null,
        suppressions: jsonArray(row.suppressions),
      }
    }
  }

  const nowMs = Date.now()
  const findingRows = db.selectFrom('findings')
    .selectAll()
    .where('host_id', '=', hostId)
    .get() as Array<Record<string, unknown>>
  const suppressions = findingRows
    .filter(f => isSuppressionActive(f, nowMs))
    .map(f => ({
      findingKey: String(f.finding_key),
      check: String(f.check),
      reason: f.suppression_reason ? String(f.suppression_reason) : null,
      expiresAt: utcIso(f.suppression_expires_at),
    }))

  return { policy, suppressions }
}

/** Scans with their detections. Returns how many were stored and how many were replays. */
export function ingestScans(host: HostRow, scans: unknown): { created: number, replayed: number } {
  const items = list(scans, 'scans')
  let created = 0
  let replayed = 0
  const alertCandidates: Array<{ signature: string, path: string, severity: Severity, source: string, sha256: string | null }> = []
  db.transaction(() => {
    for (const raw of items as Record<string, unknown>[]) {
      const scanKey = text(raw.scanKey, 'scanKey', 64)!
      if (Scan.where('host_id', host.id).where('scan_key', scanKey).first()) {
        replayed++
        continue
      }
      const detections = list(raw.detections ?? [], 'detections') as Record<string, unknown>[]
      const scan = Scan.create({
        hostId: host.id,
        scanKey,
        target: text(raw.target, 'target', 1024)!,
        trigger: oneOf(raw.trigger, 'trigger', ['manual', 'scheduled', 'upload', 'realtime', 'mail'] as const, 'manual'),
        startedAt: instant(raw.startedAt, 'startedAt')!,
        finishedAt: instant(raw.finishedAt, 'finishedAt', false),
        files: int(raw.files, 'files'),
        bytes: int(raw.bytes, 'bytes'),
        infected: detections.length,
        limited: int(raw.limited, 'limited'),
        errors: int(raw.errors, 'errors'),
        engineVersion: text(raw.engineVersion, 'engineVersion', 40, false),
        databaseVersion: text(raw.databaseVersion, 'databaseVersion', 40, false),
      })
      for (const d of detections) {
        const path = text(d.path, 'path', 4096)!
        const signature = text(d.signature, 'signature', 255)!
        const sha256 = text(d.sha256, 'sha256', 64, false)
        const action = oneOf(d.action, 'action', ['reported', 'blocked', 'quarantined', 'deleted'] as const, 'reported')
        const detSeverity = oneOf<Severity>(d.severity, 'severity', SEVERITIES, 'high')
        const detSource = oneOf(d.source, 'source', ['clamav', 'guardian', 'malwarebazaar', 'heuristic'] as const, 'clamav')
        const detection = Detection.create({
          scanId: scan.id,
          path,
          containerPath: text(d.containerPath, 'containerPath', 4096, false),
          signature,
          source: detSource,
          severity: detSeverity,
          sha256,
          action,
        })
        if (detSeverity === 'critical' || detSeverity === 'high')
          alertCandidates.push({ signature, path, severity: detSeverity, source: detSource, sha256 })
        if (action === 'quarantined' || (d.quarantine && typeof d.quarantine === 'object')) {
          const q = (d.quarantine && typeof d.quarantine === 'object' ? d.quarantine : {}) as Record<string, unknown>
          QuarantineItem.create({
            detectionId: detection.id,
            hostId: host.id,
            storedAt: text(q.storedAt, 'quarantine.storedAt', 4096, false) ?? `quarantine/${sha256 ?? crypto.randomUUID()}`,
            originalPath: text(q.originalPath, 'quarantine.originalPath', 4096, false) ?? path,
            size: int(q.size, 'quarantine.size', 0),
            sha256,
            signature,
            state: 'held',
          })
        }
      }
      created++
    }
  })
  host.update({ lastSeenAt: now() })
  for (const det of alertCandidates) {
    notifyAlertSafely({
      kind: 'detection',
      severity: det.severity,
      title: `${det.signature} detected on ${host.name}`,
      summary: `Malware signature ${det.signature} (${det.source}) matched ${det.path} on host ${host.name}.`,
      dedupKey: `detection:${host.id}:${det.signature}`,
      hostName: host.name,
      metadata: { path: det.path, signature: det.signature, source: det.source, sha256: det.sha256 },
    })
  }
  return { created, replayed }
}

/** The oldest a report is taken to be. Only its order matters, and nothing newer than this is before it. */
const MAX_REPORT_AGE_SECONDS = 366 * 86_400

/**
 * When a report's run took place, by the server's clock: now, less the seconds the host says it
 * held the report (in its offline queue). An age rather than a time, so a host whose clock is
 * wrong still has its runs put in order.
 */
function reportRunMs(ageSeconds: unknown, nowMs = Date.now()): number {
  return nowMs - Math.min(int(ageSeconds, 'ageSeconds'), MAX_REPORT_AGE_SECONDS) * 1000
}

/** Whether a stored time is after `ms`; a time that is not stored is not. */
function isAfter(value: unknown, ms: number): boolean {
  const stored = parseUtcMs(value)
  return Number.isFinite(stored) && stored > ms
}

/** Checks and keys in a findings report's coverage: as many as a report can name, no more. */
const MAX_COVERAGE_ENTRIES = 2000

function names(value: unknown, field: string, max: number): string[] {
  if (value === undefined || value === null)
    return []
  if (!Array.isArray(value))
    fail(422, `${field} must be an array`)
  if (value.length > MAX_COVERAGE_ENTRIES)
    fail(413, `${field} has more than ${MAX_COVERAGE_ENTRIES} entries`)
  return value.map((v, i) => text(v, `${field}[${i}]`, max)!)
}

/**
 * Store a host-check run's findings. With the run's coverage, a stored finding whose check ran to
 * completion and did not report it (and that the host's own suppressions did not hold back) is
 * resolved; a resolved finding that is reported again is open again. Without coverage nothing is
 * resolved, since the report cannot say which checks ran.
 *
 * A report can arrive after a later run's, from the host's offline queue. It then changes nothing
 * the later run settled: a finding seen or resolved since is left as it is, and one the later run
 * no longer had is stored as already resolved.
 */
export function ingestFindings(host: HostRow, findings: unknown, coverage: { completedChecks?: unknown, suppressedKeys?: unknown, ageSeconds?: unknown } = {}): { created: number, updated: number, resolved: number } {
  const items = list(findings, 'findings')
  const completedChecks = new Set(names(coverage.completedChecks, 'completedChecks', 120))
  const stillPresent = new Set(names(coverage.suppressedKeys, 'suppressedKeys', 255))
  let created = 0
  let updated = 0
  let resolved = 0
  const runMs = reportRunMs(coverage.ageSeconds)
  const ranAt = new Date(runMs).toISOString()
  db.transaction(() => {
    const stored = db.selectFrom('hosts').select(['completed_checks']).where('id', '=', host.id as number).first() as { completed_checks?: unknown } | undefined
    const lastCompleted = new Map(Object.entries(jsonObject(stored?.completed_checks) ?? {}).map(([check, at]) => [check, String(at)]))
    for (const raw of items as Record<string, unknown>[]) {
      const findingKey = text(raw.findingKey, 'findingKey', 255)!
      const seenMs = parseUtcMs(instant(raw.seenAt, 'seenAt', false))
      const fields = {
        check: text(raw.check, 'check', 120)!,
        category: oneOf(raw.category, 'category', FINDING_CATEGORIES),
        severity: oneOf<Severity>(raw.severity, 'severity', SEVERITIES),
        title: text(raw.title, 'title', 255)!,
        remediation: text(raw.remediation, 'remediation', 10_000, false),
        details: raw.details === undefined ? null : JSON.stringify(raw.details),
        // Never later than the run, so a host clock that is ahead cannot hold off later runs.
        lastSeenAt: Number.isFinite(seenMs) && seenMs < runMs ? new Date(seenMs).toISOString() : ranAt,
      }
      stillPresent.add(findingKey)
      const existing = Finding.where('host_id', host.id).where('finding_key', findingKey).first()
      if (existing) {
        if (isAfter(existing.last_seen_at, runMs) || isAfter(existing.resolved_at, runMs))
          continue
        existing.update({ ...fields, resolvedAt: null })
        updated++
      }
      else {
        const completedSince = lastCompleted.get(fields.check)
        const resolvedAt = isAfter(completedSince, runMs) ? completedSince! : null
        Finding.create({ hostId: host.id, findingKey, firstSeenAt: fields.lastSeenAt, suppressed: false, resolvedAt, ...fields })
        created++
      }
    }
    if (completedChecks.size === 0)
      return
    const open = db.selectFrom('findings')
      .selectAll()
      .where('host_id', '=', host.id as number)
      .whereNull('resolved_at')
      .get() as Array<{ id: number, finding_key: string, check: string, last_seen_at: unknown }>
    const gone = open
      .filter(f => completedChecks.has(String(f.check)) && !stillPresent.has(String(f.finding_key)) && !isAfter(f.last_seen_at, runMs))
      .map(f => Number(f.id))
    for (let i = 0; i < gone.length; i += 500) {
      db.updateTable('findings')
        .set({ resolved_at: ranAt, updated_at: now() })
        .where('id', 'in', gone.slice(i, i + 500))
        .execute()
    }
    resolved = gone.length

    for (const check of completedChecks) {
      if (!isAfter(lastCompleted.get(check), runMs))
        lastCompleted.set(check, ranAt)
    }
    // The newest are kept, as many as one report can name, so a host cannot grow its row forever.
    const kept = [...lastCompleted].sort((a, b) => b[1].localeCompare(a[1])).slice(0, MAX_COVERAGE_ENTRIES)
    host.update({ completedChecks: JSON.stringify(Object.fromEntries(kept)) })
  })
  host.update({ lastSeenAt: now() })
  return { created, updated, resolved }
}

/** The identity of one exposure: a CVE in one installed package version from one ecosystem. */
function exposureKey(row: { cve_id: unknown, ecosystem: unknown, package: unknown, installed_version: unknown }): string {
  return JSON.stringify([row.cve_id, row.ecosystem, row.package, row.installed_version])
}

/**
 * Replace the host's CVE exposure with this inventory run's set. `stored` counts the exposures
 * kept; `duplicates` the entries that repeated one already in the run. A run that arrives after a
 * later one's (from the host's offline queue) is `superseded` and changes nothing.
 */
export function ingestCveExposure(host: HostRow, body: { inventoryRun?: unknown, exposures?: unknown, ageSeconds?: unknown }): { stored: number, duplicates: number, superseded: boolean } {
  const run = text(body.inventoryRun, 'inventoryRun', 64)!
  const items = list(body.exposures, 'exposures') as Record<string, unknown>[]
  const rows = items.map(raw => ({
    host_id: host.id,
    inventory_run: run,
    package: text(raw.package, 'package', 255)!,
    ecosystem: oneOf(raw.ecosystem, 'ecosystem', PACKAGE_ECOSYSTEMS),
    installed_version: text(raw.installedVersion, 'installedVersion', 120)!,
    fixed_version: text(raw.fixedVersion, 'fixedVersion', 120, false),
    cve_id: text(raw.cveId, 'cveId', 32)!,
    cvss: raw.cvss === undefined || raw.cvss === null ? null : Number(raw.cvss),
    severity: oneOf<Severity>(raw.severity, 'severity', SEVERITIES, 'medium'),
    // A boolean, not 1/0: SQLite stores either, Postgres refuses an integer for a boolean column.
    kev: raw.kev === true,
    kev_due_date: text(raw.kevDueDate, 'kevDueDate', 10, false),
    uuid: crypto.randomUUID(),
    created_at: now(),
  }))
  let stored = 0
  let superseded = false
  let known = new Set<string>()
  const runMs = reportRunMs(body.ageSeconds)
  db.transaction(() => {
    const current = db.selectFrom('hosts').select(['cve_inventory_at']).where('id', '=', host.id).first() as { cve_inventory_at?: unknown } | undefined
    if (isAfter(current?.cve_inventory_at, runMs)) {
      superseded = true
      return
    }
    const previous = db.selectFrom('cve_exposures')
      .select(['cve_id', 'ecosystem', 'package', 'installed_version'])
      .where('host_id', '=', host.id)
      .get() as Array<{ cve_id: unknown, ecosystem: unknown, package: unknown, installed_version: unknown }>
    known = new Set(previous.map(exposureKey))
    db.deleteFrom('cve_exposures').where('host_id', '=', host.id).execute()
    for (let i = 0; i < rows.length; i += 500)
      stored += db.insertOrIgnore('cve_exposures', rows.slice(i, i + 500))
    host.update({ cveInventoryAt: new Date(runMs).toISOString() })
  })
  host.update({ lastSeenAt: now() })
  if (superseded)
    return { stored: 0, duplicates: 0, superseded }
  // A KEV exposure alerts when it first appears, not again on every inventory run that still
  // finds it; one fixed and later reintroduced alerts again.
  const alerted = new Set<string>()
  for (const row of rows) {
    const key = exposureKey(row)
    if (row.kev && !known.has(key) && !alerted.has(key)) {
      alerted.add(key)
      notifyAlertSafely({
        kind: 'kev_exposure',
        severity: 'critical',
        title: `CISA KEV ${row.cve_id} exposed on ${host.name}`,
        summary: `Known exploited vulnerability ${row.cve_id} affects ${row.package}@${row.installed_version} (${row.ecosystem}) on ${host.name}.`,
        dedupKey: `kev:${host.id}:${row.cve_id}:${row.ecosystem}:${row.package}:${row.installed_version}`,
        hostName: host.name,
        metadata: {
          cveId: row.cve_id,
          package: row.package,
          installedVersion: row.installed_version,
          fixedVersion: row.fixed_version,
          ecosystem: row.ecosystem,
        },
      })
    }
  }
  return { stored, duplicates: rows.length - stored, superseded }
}

export interface WafEventInput {
  eventId: string
  occurredAt: string
  site: string
  ruleId: number | null
  anomalyScore: number
  action: 'passed' | 'logged' | 'blocked'
  /** Null when the sensor did not know the client's address. */
  clientIp: string | null
  method: string
  path: string
  messages: string[]
}

/** Append WAF events, skipping any event id already stored for this host. */
export function ingestWafEvents(host: HostRow, events: WafEventInput[]): { stored: number, duplicates: number } {
  if (events.length > MAX_BATCH)
    fail(413, `more than ${MAX_BATCH} events`)
  const created = now()
  const rows = events.map(e => ({
    host_id: host.id,
    event_id: e.eventId,
    occurred_at: e.occurredAt,
    site: e.site,
    rule_id: e.ruleId,
    anomaly_score: e.anomalyScore,
    action: e.action,
    client_ip: e.clientIp,
    method: e.method,
    path: e.path,
    messages: JSON.stringify(e.messages.slice(0, 20)),
    uuid: crypto.randomUUID(),
    created_at: created,
  }))
  let stored = 0
  db.transaction(() => {
    for (let i = 0; i < rows.length; i += 500)
      stored += db.insertOrIgnore('waf_events', rows.slice(i, i + 500))
  })
  host.update({ lastSeenAt: now() })
  return { stored, duplicates: rows.length - stored }
}

/**
 * A client address as stored: null when none was reported. The unspecified addresses are what a
 * sensor writes when it has no address, not a client, and counting them as one would tie every
 * such event in the fleet together.
 */
function clientAddress(value: string | null | undefined): string | null {
  const address = value?.trim()
  if (!address || address === '0.0.0.0' || address === '::' || address === '::0')
    return null
  return address.slice(0, 45)
}

/**
 * A WAF site is the host name a request was for, with its port when one was given: letters,
 * digits, `.`, `-` and `_`, or an IPv6 address in brackets. Sites are shown in the dashboard and
 * written into generated configuration and pull request titles, so nothing else is taken.
 */
const WAF_SITE = /^(?:[\w.-]{1,253}|\[[\da-f:.]{2,45}\])(?::\d{1,5})?$/i

export function isWafSite(value: string): boolean {
  return WAF_SITE.test(value)
}

function wafSite(value: unknown): string {
  const site = text(value, 'site', 255)!
  if (!isWafSite(site))
    fail(422, 'site must be a host name, with a port if any')
  return site
}

/** Validate WAF events sent as JSON objects in Guardian's own shape. */
export function parseWafEvents(value: unknown): WafEventInput[] {
  return (list(value, 'events') as Record<string, unknown>[]).map(raw => ({
    eventId: text(raw.eventId, 'eventId', 128)!,
    occurredAt: instant(raw.occurredAt, 'occurredAt')!,
    site: wafSite(raw.site),
    ruleId: raw.ruleId === undefined || raw.ruleId === null ? null : int(raw.ruleId, 'ruleId'),
    anomalyScore: int(raw.anomalyScore, 'anomalyScore'),
    action: oneOf(raw.action, 'action', ['passed', 'logged', 'blocked'] as const),
    clientIp: clientAddress(text(raw.clientIp, 'clientIp', 45, false)),
    method: text(raw.method, 'method', 10)!,
    path: text(raw.path, 'path', 2048)!,
    messages: Array.isArray(raw.messages) ? raw.messages.filter((m): m is string => typeof m === 'string') : [],
  }))
}

/**
 * Convert zig-waf OCSF (class 6004, Web Resources Activity) audit lines, as ts-cloud's forwarder
 * ships them (one JSON object per line), into Guardian events. Lines that are not OCSF web
 * activity are skipped and counted.
 */
export function parseOcsf(ndjson: string): { events: WafEventInput[], skipped: number } {
  const events: WafEventInput[] = []
  let skipped = 0
  for (const line of ndjson.split('\n')) {
    if (line.trim() === '')
      continue
    let record: any
    try {
      record = JSON.parse(line)
    }
    catch {
      skipped++
      continue
    }
    if (record?.class_uid !== 6004) {
      skipped++
      continue
    }
    const request = record.http_request ?? {}
    const url = request.url ?? {}
    const enrichments: any[] = Array.isArray(record.enrichments) ? record.enrichments : []
    const ruleIds = enrichments.map(e => Number(e?.data?.id ?? e?.data?.rule_id ?? e?.value)).filter(n => Number.isInteger(n) && n > 0)
    const score = Number(record.unmapped?.anomaly_score ?? record.risk_score ?? 0)
    const denied = record.disposition_id === 2 || record.action_id === 2 || record.disposition === 'Blocked'
    // OCSF times are epoch milliseconds; a string is held to the same rule as Guardian's own events.
    const site = String(url.hostname ?? record.dst_endpoint?.hostname ?? 'unknown')
    if (!isWafSite(site)) {
      skipped++
      continue
    }
    const time = record.time === undefined || record.time === null
      ? now()
      : typeof record.time === 'number'
        ? (record.time >= FIRST_INSTANT && record.time <= LAST_INSTANT ? new Date(record.time).toISOString() : null)
        : typeof record.time === 'string' ? parseInstant(record.time) : null
    if (time === null) {
      skipped++
      continue
    }
    // Without an id of its own, the event is named after its line, which a replay repeats exactly;
    // the receipt time a missing `time` falls back to would make every replay a new event.
    const uid = record.metadata?.uid ?? record.uid
    events.push({
      eventId: uid !== undefined && uid !== null && String(uid) !== ''
        ? String(uid).slice(0, 128)
        : `ocsf-${createHash('sha256').update(line.trim()).digest('hex')}`,
      occurredAt: time,
      site,
      ruleId: ruleIds[0] ?? null,
      anomalyScore: Number.isFinite(score) && score >= 0 ? Math.trunc(score) : 0,
      action: denied ? 'blocked' : 'logged',
      clientIp: clientAddress(typeof record.src_endpoint?.ip === 'string' ? record.src_endpoint.ip : null),
      method: String(request.http_method ?? 'GET').slice(0, 10),
      path: String(url.path ?? '/').slice(0, 2048),
      messages: enrichments.map(e => String(e?.name ?? e?.value ?? '')).filter(Boolean).slice(0, 20),
    })
  }
  return { events, skipped }
}
