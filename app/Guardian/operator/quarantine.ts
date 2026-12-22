/**
 * Quarantined files, and the restore and delete commands sent to the hosts that hold them.
 *
 * Part of the operator layer behind the dashboard pages and `/api/operator/*`: a page's server
 * script and its JSON endpoint call the same function, so both show the same thing. Every change
 * records an entry in the audit log (app/Guardian/audit.ts).
 */
import { HttpError } from '@stacksjs/error-handling'
import { raw } from '@stacksjs/query-builder'
import { recordAudit } from '../audit'
import { hostLabels, hostName } from '../host-labels'
import { flag, jsonObject } from '../rows'
import { utcIso } from '../../../packages/core/src/time'

/** The rows of `table` whose `column` is one of `values`, read in bounded `IN` lists. */
function rowsWhereIn(table: 'detections' | 'scans' | 'quarantine_items', column: string, values: number[]): Array<Record<string, unknown>> {
  const unique = [...new Set(values)]
  const rows: Array<Record<string, unknown>> = []
  for (let i = 0; i < unique.length; i += 500)
    rows.push(...db.selectFrom(table).selectAll().where(column, 'in', unique.slice(i, i + 500)).get() as Array<Record<string, unknown>>)
  return rows
}

export interface QuarantineFilter {
  state?: string
  hostId?: number
  ids?: number[]
}

/** Items on one page of the list. */
export const QUARANTINE_PAGE = { default: 200, max: 1000 } as const

/**
 * Quarantine items, newest first, with the host and the detection each came from. Only the
 * detections and scans the items name are read, not the tables; `ids` reads only those items, and
 * a page at most `limit` of them, older than `before`.
 */
export function listQuarantineItems(filter: QuarantineFilter = {}, page: { limit?: number, before?: number } = {}) {
  const hosts = hostLabels()

  let rows: Array<Record<string, unknown>>
  if (filter.ids) {
    rows = rowsWhereIn('quarantine_items', 'id', filter.ids).sort((a, b) => Number(b.id) - Number(a.id))
    if (filter.state)
      rows = rows.filter(q => String(q.state ?? 'held') === filter.state)
  }
  else {
    let query = db.selectFrom('quarantine_items').selectAll()
    if (filter.state)
      query = query.where('state', '=', filter.state)
    // An item that names no host is its detection's scan's host's.
    if (filter.hostId)
      query = query.whereRaw(raw`(host_id = ${filter.hostId} OR (host_id IS NULL AND detection_id IN (SELECT detections.id FROM detections JOIN scans ON scans.id = detections.scan_id WHERE scans.host_id = ${filter.hostId})))`)
    if (page.before)
      query = query.where('id', '<', page.before)
    query = query.orderBy('id', 'desc')
    if (page.limit)
      query = query.limit(page.limit)
    rows = query.get() as Array<Record<string, unknown>>
  }

  const detMap = new Map<number, Record<string, unknown>>()
  for (const d of rowsWhereIn('detections', 'id', rows.filter(q => q.detection_id).map(q => Number(q.detection_id))))
    detMap.set(Number(d.id), d)
  const scanHost = new Map<number, number>()
  const unhosted = rows.filter(q => !q.host_id && q.detection_id && detMap.has(Number(q.detection_id)))
  for (const scan of rowsWhereIn('scans', 'id', unhosted.map(q => Number(detMap.get(Number(q.detection_id))!.scan_id))))
    scanHost.set(Number(scan.id), Number(scan.host_id))

  return rows.map((q) => {
    const det = q.detection_id ? detMap.get(Number(q.detection_id)) : undefined
    const hostId = q.host_id
      ? Number(q.host_id)
      : det ? (scanHost.get(Number(det.scan_id)) ?? 0) : 0
    return {
      id: Number(q.id),
      detectionId: q.detection_id ? Number(q.detection_id) : null,
      hostId,
      hostName: hostId ? hostName(hosts, hostId) : 'local',
      storedAt: utcIso(q.stored_at) ?? '',
      originalPath: String(q.original_path),
      size: Number(q.size ?? 0),
      sha256: q.sha256 ? String(q.sha256) : (det?.sha256 ? String(det.sha256) : null),
      signature: q.signature ? String(q.signature) : (det?.signature ? String(det.signature) : null),
      severity: det?.severity ? String(det.severity) : 'high',
      state: String(q.state ?? 'held'),
      restoredAt: utcIso(q.restored_at),
      restoredBy: q.restored_by ? String(q.restored_by) : null,
      restoreOverride: flag(q.restore_override),
      restoreReason: q.restore_reason ? String(q.restore_reason) : null,
      deletedAt: utcIso(q.deleted_at),
      deletedBy: q.deleted_by ? String(q.deleted_by) : null,
      deleteReason: q.delete_reason ? String(q.delete_reason) : null,
      createdAt: utcIso(q.created_at) ?? '',
    }
  }).filter((item) => {
    if (filter.state && item.state !== filter.state)
      return false
    if (filter.hostId && item.hostId !== filter.hostId)
      return false
    return true
  })
}

/** One page of the quarantine list; `nextBefore` continues it, and is null at its end. */
export function quarantinePage(filter: Omit<QuarantineFilter, 'ids'> = {}, page: { limit?: number, before?: number } = {}): { items: ReturnType<typeof listQuarantineItems>, nextBefore: number | null } {
  const limit = Math.min(Math.max(page.limit ?? QUARANTINE_PAGE.default, 1), QUARANTINE_PAGE.max)
  const found = listQuarantineItems(filter, { limit: limit + 1, before: page.before })
  const items = found.slice(0, limit)
  return { items, nextBefore: found.length > limit ? items[items.length - 1]!.id : null }
}

/** How many files are in each state, across the fleet. */
export function quarantineCounts(): { held: number, restored: number, deleted: number } {
  const counts = { held: 0, restored: 0, deleted: 0 }
  for (const row of db.selectFrom('quarantine_items').select(raw`state, count(*) AS n`).groupBy('state').get() as Array<{ state: keyof typeof counts, n: number | string }>)
    counts[row.state] = Number(row.n)
  return counts
}

/** Quarantine item id to the kind of its restore or delete command still waiting for the host. */
function openQuarantineCommands(): Map<number, string> {
  const rows = db.selectFrom('host_commands')
    .select(['kind', 'payload'])
    .where('kind', 'in', ['quarantine_restore', 'quarantine_delete'])
    .where('status', 'in', ['pending', 'delivered'])
    .get() as Array<{ kind: string, payload: unknown }>
  const open = new Map<number, string>()
  for (const row of rows) {
    const itemId = Number(jsonObject(row.payload)?.quarantineItemId)
    if (Number.isInteger(itemId) && itemId > 0)
      open.set(itemId, String(row.kind))
  }
  return open
}

export interface QuarantineCommandInput {
  action: 'restore' | 'delete'
  ids: number[]
  confirmed: boolean
  expectedCount: number
  overrideSignature?: boolean
  reason?: string
  actor: string
}

/**
 * Queue restore or permanent-delete commands for one or more quarantine items (P10.07).
 *
 * Refuses to act without explicit confirmation matching the exact file count, and refuses to
 * restore a file whose signature still matches without `overrideSignature: true` and a reason.
 */
export function queueQuarantineAction(input: QuarantineCommandInput): {
  queuedCommands: number
  affectedFiles: number
  affectedHosts: number
  commandIds: number[]
} {
  if (!Array.isArray(input.ids) || input.ids.length === 0)
    throw new HttpError(422, 'Select at least one quarantine item.')
  if (!input.ids.every(id => Number.isSafeInteger(id) && id > 0))
    throw new HttpError(422, 'Quarantine items are named by their whole-number ids.')
  if (new Set(input.ids).size !== input.ids.length)
    throw new HttpError(422, 'Each quarantine item can be selected only once.')
  if (!input.confirmed || input.expectedCount !== input.ids.length)
    throw new HttpError(422, `Confirmation required: expectedCount must equal ${input.ids.length} and confirmed must be true.`)

  const byId = new Map(listQuarantineItems({ ids: input.ids }).map(item => [item.id, item]))
  const selected = input.ids.map((id) => {
    const item = byId.get(id)
    if (!item)
      throw new HttpError(404, `Quarantine item ${id} not found.`)
    if (item.state !== 'held')
      throw new HttpError(409, `Quarantine item ${id} is already ${item.state}.`)
    // Only an enrolled host's agent can restore or delete the file; nothing would carry the
    // command out, and the item would wait for it forever.
    if (item.hostId <= 0)
      throw new HttpError(409, `Quarantine item ${id} is not held by an enrolled host, so no agent can ${input.action} it.`)
    return item
  })
  // A revoked host's credential is refused, so its agent never collects the command.
  const revoked = new Set((db.selectFrom('hosts')
    .select(['id'])
    .where('id', 'in', [...new Set(selected.map(item => item.hostId))])
    .where('enrolment_state', '=', 'revoked')
    .get() as Array<{ id: unknown }>).map(h => Number(h.id)))
  const unreachable = selected.find(item => revoked.has(item.hostId))
  if (unreachable)
    throw new HttpError(409, `Quarantine item ${unreachable.id} is on ${unreachable.hostName}, whose credential is revoked, so its agent cannot ${input.action} it. Enrol the host again first.`)

  if (input.action === 'restore') {
    const hasActiveSignature = selected.some(item => Boolean(item.signature))
    if (hasActiveSignature && !input.overrideSignature)
      throw new HttpError(422, 'Restoring a file whose signature still matches requires an explicit overrideSignature confirmation.')
    if (hasActiveSignature && (!input.reason || input.reason.trim().length < 4))
      throw new HttpError(422, 'A reason is required when overriding a matching signature on restore.')
  }

  const now = new Date().toISOString()
  const commandIds: number[] = []
  const affectedHosts = new Set<number>()

  db.transaction(() => {
    // An item already waiting for a restore or delete gets no second command: the two could
    // otherwise both be queued, and the host would carry out whichever it reached first.
    const waiting = openQuarantineCommands()
    for (const item of selected) {
      const open = waiting.get(item.id)
      if (open)
        throw new HttpError(409, `Quarantine item ${item.id} already has a ${open === 'quarantine_restore' ? 'restore' : 'delete'} waiting for its host.`)
    }
    for (const item of selected) {
      affectedHosts.add(item.hostId)
      const cmd = HostCommand.create({
        hostId: item.hostId,
        kind: input.action === 'restore' ? 'quarantine_restore' : 'quarantine_delete',
        payload: JSON.stringify({
          quarantineItemId: item.id,
          storedAt: item.storedAt,
          originalPath: item.originalPath,
          sha256: item.sha256,
        }),
        status: 'pending',
        issuedBy: input.actor,
        reason: input.reason?.trim() || null,
        overrideSignature: Boolean(input.overrideSignature),
      })
      commandIds.push(Number(cmd.id))

      if (input.action === 'restore') {
        db.updateTable('quarantine_items')
          .set({
            restored_by: input.actor,
            restore_override: Boolean(input.overrideSignature),
            restore_reason: input.reason?.trim() || null,
            updated_at: now,
          })
          .where('id', '=', item.id)
          .execute()
      }
      else {
        db.updateTable('quarantine_items')
          .set({
            deleted_by: input.actor,
            delete_reason: input.reason?.trim() || null,
            updated_at: now,
          })
          .where('id', '=', item.id)
          .execute()
      }

      recordAudit({
        actor: input.actor,
        action: input.action === 'restore' ? 'quarantine.restore_requested' : 'quarantine.delete_requested',
        targetType: 'quarantine_item',
        targetId: item.id,
        reason: input.reason?.trim() || null,
        metadata: {
          hostId: item.hostId,
          originalPath: item.originalPath,
          signature: item.signature,
          overrideSignature: Boolean(input.overrideSignature),
          permanent: input.action === 'delete',
        },
      })
    }
  })

  return {
    queuedCommands: commandIds.length,
    affectedFiles: selected.length,
    affectedHosts: affectedHosts.size,
    commandIds,
  }
}
